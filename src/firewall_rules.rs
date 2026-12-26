//! Firewall rule enumeration, mutation, and backup — via PowerShell rather
//! than the COM INetFwRule interface, deliberately: COM's INetFwRule.Name is
//! the *display* name and carries no InstanceID, while Set-NetFirewallRule
//! -Name targets the unique InstanceID we join WFP filters against. Scripts
//! are passed with -EncodedCommand to sidestep quoting entirely.

use anyhow::{bail, Context, Result};
use base64::Engine;
#[cfg(not(target_os = "linux"))]
use chrono::Utc;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
use crate::default_policy::ProfileStance;
use crate::default_policy::PROFILES_PS;
use crate::listeners::{Listener, LISTENERS_PS};
use crate::model::RuleInfo;
use crate::scope::Profile;

pub(crate) fn run_powershell(script: &str) -> Result<String> {
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let out = crate::syspath::command(crate::syspath::powershell())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .output()
        .context("spawning powershell")?;
    if !out.status.success() {
        bail!(
            "powershell failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Enumerate all firewall rules with their program/port filters joined in.
/// One PowerShell round-trip; the -All filter queries avoid a per-rule
/// association lookup, which is unusably slow across ~500 rules.
///
/// **ActiveStore, not the default.** `Get-NetFirewallRule` with no
/// `-PolicyStore` returns PersistentStore — local rules only. On a
/// domain-joined or Intune-managed machine that silently omits every rule
/// applied by Group Policy and by Windows Service Hardening, so the audit
/// would report an incomplete firewall and push traffic that matched a
/// managed rule into the unattributed bucket. ActiveStore is the resultant
/// set: local + GPO/RSOP + service stores.
///
/// `-TracePolicyStore` fills in PolicyStoreSource / PolicyStoreSourceType,
/// which is how a managed rule is told apart from one an admin made here.
/// Rules deployed by Intune live in their own MDM store and may still be
/// absent — see the verification note in docs/internals.md.
///
/// The analysis paths read rules through [`host_snapshot`] instead; this
/// stays for the callers that need rules alone (collect, support export,
/// enable).
pub fn enumerate_rules() -> Result<Vec<RuleInfo>> {
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n{RULES_PS}{}\n",
        json_section("ruleList", Some(3))
    );
    let json = run_powershell(&script)?;
    let rules: Vec<RuleInfo> =
        serde_json::from_str(json.trim()).context("parsing Get-NetFirewallRule JSON")?;
    Ok(rules)
}

/// Script fragment: every rule with its filters joined in, into `$ruleList`.
/// `foreach` statements rather than `ForEach-Object`: the pipeline cmdlet
/// costs a script-block invocation per object, which adds up over the
/// thousands of filter objects a host carries.
pub(crate) const RULES_PS: &str = r#"
$apps = @{}
foreach ($f in Get-NetFirewallApplicationFilter -All) { $apps[$f.InstanceID] = $f.Program }
$ports = @{}
foreach ($f in Get-NetFirewallPortFilter -All) {
    $ports[$f.InstanceID] = @{
        Protocol   = [string]$f.Protocol
        LocalPort  = (@($f.LocalPort)  -join ',')
        RemotePort = (@($f.RemotePort) -join ',')
    }
}
$svcs = @{}
foreach ($f in Get-NetFirewallServiceFilter -All) { $svcs[$f.InstanceID] = [string]$f.Service }
$addrs = @{}
foreach ($f in Get-NetFirewallAddressFilter -All) { $addrs[$f.InstanceID] = (@($f.RemoteAddress) -join ',') }
$ruleList = @(foreach ($r in Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore) {
    $p = $ports[$r.InstanceID]
    [pscustomobject]@{
        Name          = $r.Name
        DisplayName   = $r.DisplayName
        Description   = $r.Description
        Enabled       = [string]$r.Enabled
        Direction     = [string]$r.Direction
        Action        = [string]$r.Action
        Profile       = [string]$r.Profile
        Group         = $r.Group
        Program       = $apps[$r.InstanceID]
        Protocol      = $p.Protocol
        LocalPort     = $p.LocalPort
        RemotePort    = $p.RemotePort
        Service       = $svcs[$r.InstanceID]
        RemoteAddress = $addrs[$r.InstanceID]
        PolicyStoreSource     = [string]$r.PolicyStoreSource
        PolicyStoreSourceType = [string]$r.PolicyStoreSourceType
    }
})
"#;

/// Script fragment: interface index and network category, into `$ifaceList`.
pub(crate) const IFACES_PS: &str = r#"
$ifaceList = @(foreach ($c in Get-NetConnectionProfile) {
    [pscustomobject]@{ Index = [int]$c.InterfaceIndex; Cat = [string]$c.NetworkCategory }
})
"#;

#[derive(serde::Deserialize)]
struct IfaceProfile {
    #[serde(rename = "Index")]
    index: u32,
    #[serde(rename = "Cat")]
    cat: String,
}

fn iface_map(list: Vec<IfaceProfile>) -> HashMap<u32, Profile> {
    list.into_iter()
        .map(|p| {
            let prof = match p.cat.as_str() {
                "DomainAuthenticated" => Profile::Domain,
                "Private" => Profile::Private,
                "Public" => Profile::Public,
                _ => Profile::Unknown,
            };
            (p.index, prof)
        })
        .collect()
}

/// Map interface index -> network profile (Domain/Private/Public) from the
/// live connection profiles. Used to give each event a profile so
/// attribution can respect a rule's profile scope and split hits per
/// profile. Reflects the *current* profile of each interface (Windows
/// doesn't record the profile in the event), which is stable in practice.
pub fn interface_profile_map() -> HashMap<u32, Profile> {
    let script = format!(
        "$ErrorActionPreference = 'SilentlyContinue'\n{IFACES_PS}{}\n",
        json_section("ifaceList", None)
    );
    run_powershell(&script)
        .ok()
        .and_then(|json| serde_json::from_str::<Vec<IfaceProfile>>(json.trim()).ok())
        .map(iface_map)
        .unwrap_or_default()
}

/// Everything the analysis paths ask of PowerShell, read in one process.
///
/// Each `powershell.exe` costs ~0.5 s to start, and the NetSecurity module
/// another ~3 s to load — per process. Rules, interfaces, listening sockets
/// and the firewall profiles used to be four processes, two of them loading
/// NetSecurity, which on a Hyper-V VM was most of a `rules` run (#43).
pub struct HostSnapshot {
    pub rules: Vec<RuleInfo>,
    pub iface_profiles: HashMap<u32, Profile>,
    /// None when the socket read failed — distinct from "no listeners".
    pub listeners: Option<Vec<Listener>>,
    /// None when the profile read failed: the default stance is then
    /// unknown, never assumed.
    #[cfg(any(windows, test))]
    pub stances: Option<Vec<ProfileStance>>,
}

/// Rules, interfaces, listening sockets and profiles in one PowerShell
/// process. Fails if the rules cannot be read, as [`enumerate_rules`] does;
/// the other sections are best-effort and come back empty or None.
pub fn host_snapshot() -> Result<HostSnapshot> {
    let json = run_powershell(&snapshot_script(true))?;
    parse_snapshot(&json).with_context(|| {
        // the head of the output names a shape regression without a rerun
        let head: String = json.trim().chars().take(120).collect();
        format!("parsing host snapshot JSON (output began: {head})")
    })
}

/// [`host_snapshot`] without the rules or interfaces — listening sockets
/// and profiles only, for the cached-rules startup path, which must not pay
/// for the rule enumeration it exists to skip.
#[cfg(not(target_os = "linux"))]
pub fn host_extras() -> Option<HostSnapshot> {
    let json = run_powershell(&snapshot_script(false)).ok()?;
    parse_snapshot(&json).ok()
}

/// The combined script. The rules fragment runs under `Stop` and outside
/// any `try`, so a rule read that fails fails the whole call; every other
/// fragment is wrapped so that one throwing leaves the rest intact.
///
/// The envelope is printed piece by piece, and each section is serialised
/// by [`json_section`] — the same top-level `ConvertTo-Json -InputObject
/// @(...)` statement the single-purpose scripts have always run. No section
/// passes through a function parameter or a hashtable on the way: either
/// can hand Windows PowerShell 5.1's serialiser a wrapped array, which it
/// renders as `{"value":[...],"Count":n}`. The line breaks between pieces
/// are JSON whitespace.
pub(crate) fn snapshot_script(with_rules: bool) -> String {
    let mut s = String::from("$ErrorActionPreference = 'Stop'\n$ruleList = @()\n");
    if with_rules {
        s.push_str(RULES_PS);
    }
    s.push_str("$ErrorActionPreference = 'SilentlyContinue'\n$ifaceList = $null\n");
    if with_rules {
        s.push_str(&format!(
            "try {{{IFACES_PS}}} catch {{ $ifaceList = $null }}\n"
        ));
    }
    s.push_str(&format!(
        "try {{{LISTENERS_PS}}} catch {{ $listenerList = $null }}\n\
         try {{{PROFILES_PS}}} catch {{ $profileList = $null }}\n"
    ));
    for (key, var, depth) in SECTIONS {
        s.push_str(&format!(
            "'{key}'\nif ($null -eq ${var}) {{ 'null' }} else {{ {} }}\n",
            json_section(var, *depth)
        ));
    }
    s.push_str("'}'\n");
    s
}

/// Envelope key prefix, variable and `-Depth` of each snapshot section.
/// Rules nest a filter hashtable, hence 3; the rest are flat and keep the
/// serialiser's default, as their single-purpose scripts did.
const SECTIONS: &[(&str, &str, Option<u8>)] = &[
    ("{\"Rules\":", "ruleList", Some(3)),
    (",\"Ifaces\":", "ifaceList", None),
    (",\"Listeners\":", "listenerList", None),
    (",\"Profiles\":", "profileList", None),
];

/// The one statement that turns a fragment's variable into JSON, shared by
/// the snapshot and the single-purpose scripts so the two cannot diverge.
fn json_section(var: &str, depth: Option<u8>) -> String {
    match depth {
        Some(d) => format!("ConvertTo-Json -InputObject @(${var}) -Compress -Depth {d}"),
        None => format!("ConvertTo-Json -InputObject @(${var}) -Compress"),
    }
}

/// Parse what [`snapshot_script`] prints. `Rules` is required — a payload
/// without it is a failed read, not an empty firewall.
pub(crate) fn parse_snapshot(json: &str) -> Result<HostSnapshot> {
    #[derive(serde::Deserialize)]
    struct Raw {
        #[serde(rename = "Rules")]
        rules: Vec<RuleInfo>,
        #[serde(rename = "Ifaces", default)]
        ifaces: Option<Vec<IfaceProfile>>,
        #[serde(rename = "Listeners", default)]
        listeners: Option<Vec<Listener>>,
        #[cfg(any(windows, test))]
        #[serde(rename = "Profiles", default)]
        profiles: Option<Vec<ProfileStance>>,
    }
    let raw: Raw = serde_json::from_str(json.trim())?;
    Ok(HostSnapshot {
        rules: raw.rules,
        iface_profiles: raw.ifaces.map(iface_map).unwrap_or_default(),
        listeners: raw.listeners,
        #[cfg(any(windows, test))]
        stances: raw.profiles,
    })
}

/// Cached rule set (JSON) for instant startup; refreshed each run. Lives
/// alongside the DB under the ACL-protected data dir.
fn rules_cache_path() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    Path::new(&base).join("firebreak").join("rules-cache.json")
}

pub fn save_rules_cache(rules: &[RuleInfo]) {
    if let Ok(json) = serde_json::to_string(rules) {
        let _ = std::fs::write(rules_cache_path(), json);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn load_rules_cache() -> Option<Vec<RuleInfo>> {
    let json = std::fs::read_to_string(rules_cache_path()).ok()?;
    serde_json::from_str(&json).ok()
}

/// Directory where backups land: %ProgramData%\firebreak\backups
#[cfg(not(target_os = "linux"))]
pub fn backup_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    Path::new(&base).join("firebreak").join("backups")
}

/// Export the full firewall policy before any mutation. Produces a
/// restorable .wfw (netsh advfirewall import) plus a JSON rule dump for
/// human-readable diffing. Returns the .wfw path.
#[cfg(not(target_os = "linux"))]
pub fn backup_policy(rules: &[RuleInfo]) -> Result<PathBuf> {
    let dir = backup_dir();
    crate::secure_dir::ensure_secured_dir(&dir)?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let wfw = dir.join(format!("firewall-{stamp}.wfw"));
    let json = dir.join(format!("rules-{stamp}.json"));

    let out = crate::syspath::command(crate::syspath::system32_tool("netsh.exe"))
        .args(["advfirewall", "export", &wfw.to_string_lossy()])
        .output()
        .context("running netsh advfirewall export")?;
    if !out.status.success() {
        bail!(
            "netsh export failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    std::fs::write(&json, serde_json::to_string_pretty(rules)?)?;
    Ok(wfw)
}

/// Names per Set-NetFirewallRule invocation: keeps the -EncodedCommand
/// well under the 32,767-char Windows command-line limit even with long
/// InstanceIDs, so a big batch can't fail wholesale after confirmation.
#[cfg(not(target_os = "linux"))]
const RULES_PER_INVOCATION: usize = 100;

/// Enable/disable a single rule by unique Name (InstanceID) — the apply
/// worker goes rule-by-rule so progress and per-rule failures are exact.
#[cfg(not(target_os = "linux"))]
pub fn set_rule_enabled(rule_name: &str, enabled: bool) -> Result<()> {
    set_rules_enabled(std::slice::from_ref(&rule_name.to_string()), enabled)
}

/// Narrow (or widen) a rule's profile scope, e.g. `-Profile Domain,Private`
/// to turn it off for Public. The rule is left enabled (you keep it active
/// on the remaining profiles). `profile_arg` is a comma-separated set or
/// "Any". Backup first — the UI's Apply flow does.
#[cfg(not(target_os = "linux"))]
pub fn set_rule_profiles(rule_name: &str, profile_arg: &str) -> Result<()> {
    let name = rule_name.replace('\'', "''");
    // profile_arg is a controlled token set (Any / Domain,Private,Public
    // combinations from ProfileSet), passed unquoted so PowerShell coerces
    // it to the Profile flags enum. Reject anything unexpected defensively.
    let prof: String = profile_arg
        .split(',')
        .map(str::trim)
        .filter(|p| matches!(*p, "Any" | "Domain" | "Private" | "Public"))
        .collect::<Vec<_>>()
        .join(",");
    if prof.is_empty() {
        bail!("no valid profiles in '{profile_arg}'");
    }
    let script = format!(
        r#"
$ErrorActionPreference = 'Stop'
Set-NetFirewallRule -Name '{name}' -Profile {prof} -Enabled True
"#
    );
    run_powershell(&script)?;
    Ok(())
}

/// Enable/disable rules by unique Name (InstanceID). Backup first — this
/// module doesn't do it for you; the UI's Apply flow does. On error,
/// reports how many rules had already been applied.
#[cfg(not(target_os = "linux"))]
pub fn set_rules_enabled(rule_names: &[String], enabled: bool) -> Result<()> {
    let value = if enabled { "True" } else { "False" };
    let mut applied = 0usize;
    for chunk in rule_names.chunks(RULES_PER_INVOCATION) {
        let list = chunk
            .iter()
            .map(|n| format!("'{}'", n.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            r#"
$ErrorActionPreference = 'Stop'
Set-NetFirewallRule -Name @({list}) -Enabled {value}
"#
        );
        run_powershell(&script).with_context(|| {
            format!(
                "setting Enabled={value}: {applied} of {} rules were applied before this \
                 chunk failed",
                rule_names.len()
            )
        })?;
        applied += chunk.len();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = r#"{"Name":"{a}","DisplayName":"Remote Desktop","Description":null,
        "Enabled":"True","Direction":"Inbound","Action":"Allow","Profile":"Any","Group":null,
        "Program":null,"Protocol":"TCP","LocalPort":"3389","RemotePort":"Any","Service":null,
        "RemoteAddress":"Any","PolicyStoreSource":"PersistentStore",
        "PolicyStoreSourceType":"Local"}"#;

    #[test]
    fn a_full_snapshot_parses_every_section() {
        let json = format!(
            r#"{{"Rules":[{RULE},{RULE}],
                "Ifaces":[{{"Index":4,"Cat":"DomainAuthenticated"}},{{"Index":9,"Cat":"Public"}}],
                "Listeners":[{{"Proto":"TCP","LocalAddress":"0.0.0.0","LocalPort":3389,"Pid":1100,
                    "ProcessName":"svchost","ProcessPath":"C:\\Windows\\System32\\svchost.exe"}}],
                "Profiles":[{{"Name":"Domain","Enabled":"True","Inbound":"Block"}},
                    {{"Name":"Public","Enabled":"False","Inbound":"Block"}}]}}"#
        );
        let snap = parse_snapshot(&json).expect("parses");
        assert_eq!(snap.rules.len(), 2);
        assert_eq!(snap.rules[0].local_port.as_deref(), Some("3389"));
        assert_eq!(snap.iface_profiles.get(&4), Some(&Profile::Domain));
        assert_eq!(snap.iface_profiles.get(&9), Some(&Profile::Public));
        let ls = snap.listeners.expect("listeners");
        assert_eq!((ls[0].local_port, ls[0].pid), (3389, 1100));
        let st = snap.stances.expect("profiles");
        assert_eq!(st.len(), 2);
        assert_eq!(st[1].enabled, "False");
    }

    /// A section whose fragment threw comes back null: the rules survive,
    /// and the stance is unknown rather than read as "no profiles".
    #[test]
    fn null_optional_sections_leave_the_rules_intact() {
        let json =
            format!(r#"{{"Rules":[{RULE}],"Ifaces":null,"Listeners":null,"Profiles":null}}"#);
        let snap = parse_snapshot(&json).expect("parses");
        assert_eq!(snap.rules.len(), 1);
        assert!(snap.iface_profiles.is_empty());
        assert!(snap.listeners.is_none());
        assert!(snap.stances.is_none());
    }

    #[test]
    fn single_element_and_empty_sections_parse() {
        let json = format!(
            r#"{{"Rules":[{RULE}],"Ifaces":[{{"Index":1,"Cat":"Private"}}],"Listeners":[],
                "Profiles":[{{"Name":"Private","Enabled":"True","Inbound":"NotConfigured"}}]}}"#
        );
        let snap = parse_snapshot(&json).expect("parses");
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.iface_profiles.get(&1), Some(&Profile::Private));
        assert_eq!(snap.listeners.map(|l| l.len()), Some(0));
        assert_eq!(snap.stances.map(|s| s.len()), Some(1));
    }

    /// No Rules key is a failed read, never an empty firewall.
    #[test]
    fn a_snapshot_without_rules_is_an_error() {
        assert!(parse_snapshot(r#"{"Ifaces":[],"Listeners":[],"Profiles":[]}"#).is_err());
        assert!(parse_snapshot("").is_err());
    }

    /// One script carries every fragment the single-purpose readers use, so
    /// the two cannot drift apart; and only the rules run unguarded.
    #[test]
    fn the_snapshot_script_carries_every_fragment() {
        let s = snapshot_script(true);
        for (name, frag) in [
            ("rules", RULES_PS),
            ("ifaces", IFACES_PS),
            ("listeners", LISTENERS_PS),
            ("profiles", PROFILES_PS),
        ] {
            assert!(s.contains(frag), "{name} fragment missing");
        }
        let stop = s.find("'Stop'").expect("Stop");
        let rules_at = s.find(RULES_PS).expect("rules");
        let silent = s.find("'SilentlyContinue'").expect("SilentlyContinue");
        assert!(
            stop < rules_at && rules_at < silent,
            "rules must run under Stop"
        );
        assert!(
            !s[..silent].contains("try {"),
            "a rule failure must fail the call"
        );
        for frag in [IFACES_PS, LISTENERS_PS, PROFILES_PS] {
            assert!(
                s.contains(&format!("try {{{frag}}} catch")),
                "an optional fragment must be guarded"
            );
        }
        for key in [
            r#"{"Rules":"#,
            r#","Ifaces":"#,
            r#","Listeners":"#,
            r#","Profiles":"#,
        ] {
            assert!(s.contains(key), "{key} missing from the envelope");
        }
        // the cached-rules path must not pay for the rules it skips
        let extras = snapshot_script(false);
        assert!(!extras.contains(RULES_PS) && !extras.contains(IFACES_PS));
        assert!(extras.contains(LISTENERS_PS) && extras.contains(PROFILES_PS));
    }

    /// Every section is serialised by the very statement the single-purpose
    /// scripts run, at the top level of the script: never through a
    /// function parameter, where Windows PowerShell 5.1 can wrap an array
    /// as `{"value":[...],"Count":n}`.
    #[test]
    fn each_section_is_serialised_as_the_standalone_scripts_do() {
        let s = snapshot_script(true);
        assert!(!s.contains("function "), "no section may pass a function");
        for (var, depth) in [
            ("ruleList", Some(3)),
            ("ifaceList", None),
            ("listenerList", None),
            ("profileList", None),
        ] {
            let stmt = json_section(var, depth);
            assert!(
                s.contains(&format!(
                    "if ($null -eq ${var}) {{ 'null' }} else {{ {stmt} }}"
                )),
                "{var} serialised differently"
            );
        }
        assert_eq!(
            json_section("ruleList", Some(3)),
            "ConvertTo-Json -InputObject @($ruleList) -Compress -Depth 3"
        );
        assert_eq!(
            json_section("ifaceList", None),
            "ConvertTo-Json -InputObject @($ifaceList) -Compress"
        );
    }

    /// The envelope arrives as PowerShell prints it: one output line per
    /// piece, CRLF between them, which is JSON whitespace.
    #[test]
    fn the_envelope_parses_as_powershell_prints_it() {
        let printed = format!(
            "{{\"Rules\":\r\n[{RULE}]\r\n,\"Ifaces\":\r\nnull\r\n,\"Listeners\":\r\n[]\r\n\
             ,\"Profiles\":\r\n[{{\"Name\":\"Public\",\"Enabled\":\"True\",\"Inbound\":\"Block\"}}]\r\n}}\r\n"
        );
        let snap = parse_snapshot(&printed).expect("parses");
        assert_eq!(snap.rules.len(), 1);
        assert!(snap.iface_profiles.is_empty());
        assert_eq!(snap.listeners.map(|l| l.len()), Some(0));
        assert_eq!(snap.stances.map(|s| s.len()), Some(1));
    }

    /// The script travels as UTF-16 base64 on the command line, which
    /// Windows caps at 32,767 characters.
    #[test]
    fn the_snapshot_script_fits_on_a_command_line() {
        let utf16 = snapshot_script(true).encode_utf16().count() * 2;
        assert!(utf16.div_ceil(3) * 4 < 30_000, "encoded script too long");
    }
}
