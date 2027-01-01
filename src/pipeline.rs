//! The analysis pipeline, callable from the UI worker thread or the
//! console (--no-ui / --enable-only) paths. Opens its own Store — SQLite
//! connections are cheap and this keeps the UI thread free of DB state.

use anyhow::{Context, Result};
use chrono::Utc;
use std::collections::BTreeSet;
use std::path::Path;

#[cfg(windows)]
use crate::filter_map;
use crate::listeners::{self, Listener};
use crate::model::RuleUsage;
use crate::store::Store;
use crate::{app_identity, audit_control, baseline_checks, event_query, firewall_rules, ui};

pub fn now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// The build's version: major.minor.patch, e.g. "0.7.12". The patch
/// component is the release counter and simply goes up; there is no
/// separate build number, so what the app reports is exactly what the
/// Cargo manifest and the release tag say.
pub fn version_string() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "this host".to_string())
}

/// Group key for a rule's DisplayName + direction, shared by profile
/// variants of the same rule. Used both when attributing a FilterOrigin
/// that is a DisplayName and when looking a rule's usage back up.
fn disp_key(display_name: &str, direction: &str) -> String {
    let dir = if direction.eq_ignore_ascii_case("inbound") {
        "in"
    } else if direction.eq_ignore_ascii_case("outbound") {
        "out"
    } else {
        "?"
    };
    format!("disp:{}|{}", display_name.to_lowercase(), dir)
}

/// Friendlier label for a default/system-filter FilterOrigin.
fn describe_origin(origin: &str) -> String {
    let lc = origin.to_lowercase();
    if lc == "unknown" || lc.is_empty() {
        "Unknown — decided by a default/system filter, not a firewall rule".into()
    } else if lc.contains("default outbound") {
        "Default outbound policy (allow) — no specific rule".into()
    } else if lc.contains("default inbound") {
        "Default inbound policy (block) — no specific rule".into()
    } else if lc.contains("boot") {
        format!("{origin} — boot-time default filter")
    } else if lc.contains("stealth") {
        format!("{origin} — stealth-mode default filter")
    } else if lc.contains("appcontainer") || lc.contains("loopback") || lc.contains("quarantine") {
        format!("{origin} — system filter (not a firewall rule)")
    } else {
        format!("{origin} — default/system filter")
    }
}

/// One unattributed bucket, explained: the default/system WFP filter the
/// events matched (by recorded FilterOrigin name when we have it).
pub struct UnmatchedRow {
    pub filter_name: String,
    pub usage: RuleUsage,
}

pub struct AnalysisResult {
    pub rows: Vec<ui::RuleRow>,
    pub ctx: ui::AuditContext,
    pub unmatched: Vec<UnmatchedRow>,
    pub listeners: Vec<Listener>,
}

/// Is Filtering Platform Connection auditing fully on?
pub fn audit_enabled() -> Result<bool> {
    Ok(audit_control::query_audit_state()?.fully_enabled())
}

/// Clear aggregated usage + checkpoint so the next run re-scans the whole
/// Security log. Manual counterpart to the automatic model-change reset.
pub fn reset(db_path: &Path) -> Result<()> {
    Store::open(db_path)?.reset_ingestion()
}

/// Restore the audit policy + Security log size recorded before firebreak
/// first changed them. Returns a human-readable summary.
pub fn restore_audit_state(store: &Store) -> Result<String> {
    let mut msg = String::new();
    match (
        store.get_meta("prior_audit_success")?,
        store.get_meta("prior_audit_failure")?,
    ) {
        (Some(s), Some(f)) => {
            let state = audit_control::AuditState {
                success: s == "true",
                failure: f == "true",
            };
            audit_control::set_auditing(state)?;
            store.delete_meta("prior_audit_success")?;
            store.delete_meta("prior_audit_failure")?;
            msg = format!(
                "Audit policy restored (success={}, failure={}).",
                state.success, state.failure
            );
        }
        _ => msg.push_str("No prior audit state recorded — nothing to restore."),
    }
    if let Some(bytes) = store.get_meta("prior_log_max_bytes")? {
        if let Ok(bytes) = bytes.parse::<u64>() {
            audit_control::set_security_log_max_bytes(bytes)?;
            msg = format!("{msg} Security log size restored to {bytes} bytes.");
        }
        store.delete_meta("prior_log_max_bytes")?;
    }
    Ok(msg)
}

/// Default CSV filename for the save dialog.
pub fn default_csv_name() -> String {
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    format!("firebreak-usage-{stamp}.csv")
}

/// Export every rule row (as currently analyzed) to CSV at `path`.
pub fn export_csv(rows: &[ui::RuleRow], path: &Path) -> Result<()> {
    let mut out = String::new();
    out.push_str("Rule,DisplayName,Direction,Action,Profiles,Scope,Source,Enabled,Allow,Block,Domain(A/B),Private(A/B),Public(A/B),LastSeen,DistinctPeers,AppsObserved,ListeningNow\n");
    let cell = |s: &str| -> String {
        if s.contains([',', '"', '\n']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    for r in rows {
        // The catch-all verdict row is not a rule and has no counts. In a
        // sheet whose Allow/Block columns are numbers, it would export as
        // zero — which reads as "measured, never matched".
        if r.is_default_policy() {
            continue;
        }
        // An unmeasured rule leaves every count cell blank: a 0 there reads
        // as "measured, never matched", which is the list rules get deleted
        // from.
        let count = |n: i64| n.to_string();
        let (allow, block, domain, private, public, last, peers) = match &r.hits {
            ui::Hits::Unmeasured => Default::default(),
            ui::Hits::Measured(None) => (
                count(0),
                count(0),
                "0/0".to_string(),
                "0/0".to_string(),
                "0/0".to_string(),
                String::new(),
                count(0),
            ),
            ui::Hits::Measured(Some(u)) => {
                let prof = |name: &str| -> String {
                    u.by_profile
                        .iter()
                        .find(|(p, _, _)| p == name)
                        .map(|(_, a, b)| format!("{a}/{b}"))
                        .unwrap_or_else(|| "0/0".into())
                };
                (
                    count(u.allow_count),
                    count(u.block_count),
                    prof("Domain"),
                    prof("Private"),
                    prof("Public"),
                    u.last_seen.clone().unwrap_or_default(),
                    count(u.distinct_peers),
                )
            }
        };
        let line = [
            cell(&r.rule.name),
            cell(&r.rule.display_name),
            cell(&r.rule.direction),
            cell(&r.rule.action),
            cell(&r.rule.profile),
            cell(&listeners::scope_summary(&r.rule)),
            // where the rule came from: a centrally-managed rule cannot be
            // changed here for long, which matters when acting on the export
            cell(&match r.rule.policy_source.as_deref() {
                Some(src) if !src.is_empty() => format!("{} ({src})", r.rule.source_label()),
                _ => r.rule.source_label().to_string(),
            }),
            cell(if r.rule.is_enabled() { "True" } else { "False" }),
            allow,
            block,
            cell(&domain),
            cell(&private),
            cell(&public),
            cell(&last),
            peers,
            cell(&r.seen_apps.join("; ")),
            cell(&r.listening.join("; ")),
        ]
        .join(",");
        out.push_str(&line);
        out.push('\n');
    }
    std::fs::write(path, out).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Analyze events from an exported .evtx file (e.g. from another device)
/// against the current host's firewall rules. Writes into `scratch_db` (a
/// dedicated import DB, never the live store). `reset_first` clears any prior
/// import so a fresh single-file review doesn't concatenate; false appends
/// (multi-machine review).
///
/// Windows-only: reading a .evtx needs the EvtQuery API, so there is no
/// Linux path here. A Linux host reviews Linux evidence, not Windows events.
#[cfg(windows)]
pub fn import_evtx(
    scratch_db: &Path,
    evtx_path: &Path,
    reset_first: bool,
    progress: &dyn Fn(&str),
) -> Result<AnalysisResult> {
    progress("Loading firewall rules…");
    let rules = firewall_rules::enumerate_rules()
        .ok()
        .or_else(firewall_rules::load_rules_cache)
        .context("no firewall rules available to match against")?;
    let iface_profiles = firewall_rules::interface_profile_map();
    let name = evtx_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let host = format!("imported: {name}");
    let note = format!(
        "Imported events from {name}, matched against THIS host's rules — export a full \
         bundle from the target (Settings → Save collection script) for exact results. Read-only."
    );
    import_events(
        scratch_db,
        evtx_path,
        rules,
        iface_profiles,
        host,
        note,
        reset_first,
        progress,
    )
}

/// Import a firebreak-export bundle: the target's own rules and interface
/// profiles ride along, so attribution reflects THAT device, not this one.
/// Windows-only for the same reason as [`import_evtx`].
#[cfg(windows)]
pub fn import_bundle(
    scratch_db: &Path,
    zip_path: &Path,
    reset_first: bool,
    progress: &dyn Fn(&str),
) -> Result<AnalysisResult> {
    progress("Opening bundle…");
    let b = crate::collect::read_bundle(zip_path)?;
    let host = format!("{} (imported)", b.manifest.hostname);
    let note = format!(
        "Reviewing an export from {} (collected {}). Read-only — apply changes on the \
         device itself.",
        b.manifest.hostname,
        b.manifest
            .collected_at
            .get(..10)
            .unwrap_or(&b.manifest.collected_at),
    );
    let result = import_events(
        scratch_db,
        &b.events_path,
        b.rules,
        b.profiles,
        host,
        note,
        reset_first,
        progress,
    );
    let _ = std::fs::remove_file(&b.events_path); // temp extraction
    result
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn import_events(
    scratch_db: &Path,
    evtx_path: &Path,
    rules: Vec<crate::model::RuleInfo>,
    iface_profiles: std::collections::HashMap<u32, crate::scope::Profile>,
    host_label: String,
    note: String,
    reset_first: bool,
    progress: &dyn Fn(&str),
) -> Result<AnalysisResult> {
    let store = Store::open(scratch_db)?;
    if reset_first {
        store.reset_ingestion()?;
    }

    let scope_index = crate::scope::ScopeIndex::build(&rules, &crate::model::vocabulary());
    let device_map = app_identity::device_path_map();

    store.begin()?;
    let mut events_processed: u64 = 0;
    let mut unmatched_events: u64 = 0;
    let mut failed: Option<String> = None;
    let mut bucket_labels: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    progress("Reading events from file…");
    let ingest = event_query::query_events_from_file(evtx_path, |ev| {
        events_processed += 1;
        let app = app_identity::normalize_path(&ev.application, &device_map);
        let conn = crate::scope::Conn::from_event(&ev, &app, &iface_profiles);
        let profile = conn.profile.label();
        let matched = scope_index.matching_rules(&conn);
        if matched.is_empty() {
            unmatched_events += 1;
            let origin = ev.filter_origin.as_deref().unwrap_or("Unknown").trim();
            let origin = if origin.is_empty() { "Unknown" } else { origin };
            let bucket = format!("default:{origin}");
            bucket_labels
                .entry(bucket.clone())
                .or_insert_with(|| origin.to_string());
            if let Err(e) = store.record_event(&bucket, &ev, &app, profile) {
                failed.get_or_insert(format!("{e:#}"));
            }
        } else {
            for rule_name in matched {
                if let Err(e) = store.record_event(rule_name, &ev, &app, profile) {
                    failed.get_or_insert(format!("{e:#}"));
                }
            }
        }
    });
    let skipped = match ingest {
        Ok(n) => n,
        Err(e) => {
            let _ = store.rollback();
            return Err(e).context("reading .evtx file");
        }
    };
    // An import that silently stored only some of the file is worse than one
    // that refuses: the analyst would be reading a partial picture of
    // another machine and have no way to tell.
    if let Some(why) = failed {
        let _ = store.rollback();
        return Err(anyhow::anyhow!(
            "an event from this file could not be stored, so the import was discarded rather \
             than left partial. Cause: {why}"
        ));
    }
    let note = if skipped > 0 {
        format!(
            "{skipped} event(s) in the file matched the audit filter but could not be \
             parsed and are not reflected below. {note}"
        )
    } else {
        note
    };
    for (id, label) in &bucket_labels {
        let _ = store.set_bucket_label(id, label);
    }
    store.commit()?;

    progress("Building report…");
    let listener_list = Vec::new(); // listeners are local/live; N/A for an import
    let all_usage = store.all_usage()?;
    let reviewed = store.load_reviewed().unwrap_or_default();
    let rows = build_rows(rules, &all_usage, &listener_list, &reviewed);
    let unmatched = build_unmatched(&store)?;
    // scratch DB is kept for the session so further "Add" imports accumulate

    Ok(AnalysisResult {
        rows,
        ctx: ui::AuditContext {
            hostname: host_label,
            backend: "wfp".into(),
            auditing_active: true,
            collection_started: None,
            collection_resumed: None,
            last_ingest: Some(now_iso()),
            events_processed,
            unmatched_events,
            note,
            // An imported bundle describes another machine. This host's
            // default stance says nothing about that one's.
            default_inbound: None,
        },
        unmatched,
        listeners: listener_list,
    })
}

/// First-run path: record prior audit config, enable auditing, size the
/// log, snapshot rules, and start the checkpoint cursor. Idempotent.
/// Stop collecting: turn Filtering Platform Connection auditing back off.
///
/// Windows-side only: on Linux the UI's `backend` alias is `linux::bridge`,
/// which has its own — there is no audit policy to turn off there.
///
/// The counterpart of [`enable_collection`], and the Windows half of the
/// UI's Stop button. Collected evidence is left alone — this stops new
/// evidence accruing, it does not discard what was gathered.
#[cfg(not(target_os = "linux"))]
pub fn stop_collection(db_path: &Path) -> Result<String> {
    // So `status` can tell our own Stop from Group Policy undoing our enable.
    // Written first, and best-effort: if the store cannot be written, the
    // Stop still has to happen, and a Stop that turned auditing off must not
    // report failure. A stale marker after a failed Stop is harmless,
    // because `status` reads live audit state and shows collecting = yes.
    if let Err(e) = Store::open(db_path).and_then(|s| s.set_meta("collection_stopped", &now_iso()))
    {
        errln!("warning: could not record the stop: {e:#}");
    }
    audit_control::set_auditing(audit_control::AuditState {
        success: false,
        failure: false,
    })?;
    Ok("Connection auditing turned off. Collected evidence is kept.".into())
}

/// Records when collection started. The first enable sets
/// `collection_started`, which never moves after that (`status` and
/// `report --json` report it as the first start). An enable that turns
/// auditing back on after an off period sets `collection_resumed` as well:
/// the ingest resumes from the old checkpoint and nothing in the log marks
/// the gap, so this is the only record that coverage was not continuous.
/// An enable while auditing is already on changes nothing.
pub(crate) fn stamp_collection_start(store: &Store, was_collecting: bool, now: &str) -> Result<()> {
    if store.get_meta("collection_started")?.is_none() {
        store.set_meta("collection_started", now)?;
    } else if !was_collecting {
        store.set_meta("collection_resumed", now)?;
    }
    Ok(())
}

/// The host calls [`enable_collection`] makes, so its sequencing — above
/// all that the resume stamp sees the audit state from *before* the enable —
/// is testable from any host.
trait CollectionHost {
    fn query_audit_state(&self) -> Result<audit_control::AuditState>;
    fn enable_auditing(&self) -> Result<()>;
    fn security_log_max_bytes(&self) -> Result<u64>;
    fn set_security_log_max_bytes(&self, bytes: u64) -> Result<()>;
    fn newest_record_id(&self) -> Result<Option<u64>>;
    fn enumerate_rules(&self) -> Result<Vec<crate::model::RuleInfo>>;
}

struct LiveHost;

impl CollectionHost for LiveHost {
    fn query_audit_state(&self) -> Result<audit_control::AuditState> {
        audit_control::query_audit_state()
    }
    fn enable_auditing(&self) -> Result<()> {
        audit_control::enable_auditing()
    }
    fn security_log_max_bytes(&self) -> Result<u64> {
        audit_control::security_log_max_bytes()
    }
    fn set_security_log_max_bytes(&self, bytes: u64) -> Result<()> {
        audit_control::set_security_log_max_bytes(bytes)
    }
    fn newest_record_id(&self) -> Result<Option<u64>> {
        event_query::newest_record_id()
    }
    fn enumerate_rules(&self) -> Result<Vec<crate::model::RuleInfo>> {
        firewall_rules::enumerate_rules()
    }
}

pub fn enable_collection(db_path: &Path, progress: &dyn Fn(&str)) -> Result<()> {
    enable_collection_on(&LiveHost, db_path, progress)
}

fn enable_collection_on(
    host: &dyn CollectionHost,
    db_path: &Path,
    progress: &dyn Fn(&str),
) -> Result<()> {
    let store = Store::open(db_path)?;
    let audit_state = host.query_audit_state()?;
    if !audit_state.fully_enabled() {
        // record what we're about to change, once, so --restore-audit can
        // put the host back exactly as found
        if store.get_meta("prior_audit_success")?.is_none() {
            store.set_meta("prior_audit_success", &audit_state.success.to_string())?;
            store.set_meta("prior_audit_failure", &audit_state.failure.to_string())?;
        }
        progress("Enabling Filtering Platform Connection auditing…");
        host.enable_auditing()?;
    }
    store.delete_meta("collection_stopped")?;
    match host.security_log_max_bytes() {
        Ok(current) => {
            if current < audit_control::DEFAULT_SECURITY_LOG_BYTES {
                if store.get_meta("prior_log_max_bytes")?.is_none() {
                    store.set_meta("prior_log_max_bytes", &current.to_string())?;
                }
                progress("Raising Security log size…");
                if let Err(e) =
                    host.set_security_log_max_bytes(audit_control::DEFAULT_SECURITY_LOG_BYTES)
                {
                    errln!("warning: could not resize Security log: {e:#}");
                }
            }
        }
        Err(e) => errln!("warning: could not read Security log size: {e:#}"),
    }
    let now = now_iso();
    stamp_collection_start(&store, audit_state.fully_enabled(), &now)?;
    if store.checkpoint_record_id()?.is_none() {
        // start the cursor at the newest existing record so pre-enable
        // history (from any earlier auditing period) isn't swept in; the
        // adoption path in analyze() handles auditing that predates us
        let start = host.newest_record_id()?.unwrap_or(0);
        store.set_checkpoint_record_id(start)?;
    }
    progress("Snapshotting rule set…");
    match host.enumerate_rules() {
        Ok(rules) => store.snapshot_rules(&rules, &now)?,
        Err(e) => errln!("warning: rule snapshot failed: {e:#}"),
    }
    Ok(())
}

/// Everything filtering traffic that is not a firewall rule, as read-only
/// rows. Defender network protection, VPN clients and third-party security
/// software enforce through WFP callouts, so their blocks match no rule —
/// showing them is how a block with no rule behind it gets a name.
///
/// Best-effort: enumeration needs elevation and can fail, and a missing list
/// costs explanations rather than correctness.
#[cfg(windows)]
fn wfp_pseudo_rules() -> Vec<crate::model::RuleInfo> {
    filter_map::enumerate_filters()
        .map(|f| filter_map::pseudo_rules(&f))
        .unwrap_or_default()
}

#[cfg(not(windows))]
fn wfp_pseudo_rules() -> Vec<crate::model::RuleInfo> {
    Vec::new()
}

/// The host's stance on inbound traffic no rule matched: the fact for the
/// evidence header, and a synthetic table row per distinct verdict.
///
/// Windows keeps this per profile, and the profiles need not agree — a
/// machine can block on Domain and Private while its Public profile has the
/// firewall switched off entirely. One row each, carrying the profiles it
/// applies to, so the table says which network the gap is on.
#[cfg(windows)]
fn default_inbound(
    snap: Option<&firewall_rules::HostSnapshot>,
) -> (Option<ui::DefaultInbound>, Vec<ui::RuleRow>) {
    default_inbound_from(snap.and_then(|s| s.stances.as_deref()))
}

/// [`default_inbound`] from the profiles the snapshot read. None — the read
/// failed — is an unknown stance with no rows, never an assumed block.
#[cfg(any(windows, test))]
fn default_inbound_from(
    profiles: Option<&[crate::default_policy::ProfileStance]>,
) -> (Option<ui::DefaultInbound>, Vec<ui::RuleRow>) {
    let Some(stance) = profiles.and_then(crate::default_policy::interpret_windows) else {
        return (None, Vec::new());
    };
    let detail = stance.detail();
    let rows = stance
        .grouped()
        .into_iter()
        .map(|(verdict, profiles)| {
            let arg = profiles.join(",");
            crate::default_policy::row(
                verdict,
                &arg,
                &detail,
                format!(
                    "Inbound traffic matching none of the rules above, on the {arg} profile(s). \
                     Read from Windows Firewall, not configured by Firebreak. Traffic on a \
                     connection this host started is allowed before this is reached."
                ),
            )
        })
        .collect();
    (
        Some(ui::DefaultInbound {
            headline: stance.headline(),
            socket_note: stance.socket_note(),
            source: "Windows Firewall profiles".into(),
            detail,
        }),
        rows,
    )
}

#[cfg(not(windows))]
fn default_inbound(
    _snap: Option<&firewall_rules::HostSnapshot>,
) -> (Option<ui::DefaultInbound>, Vec<ui::RuleRow>) {
    (None, Vec::new())
}

/// Build the report rows from rules + aggregated usage + current listeners.
/// Usage is looked up by exact InstanceID, else by the DisplayName+direction
/// group key (profile variants share it).
fn build_rows(
    rules: Vec<crate::model::RuleInfo>,
    all_usage: &std::collections::HashMap<String, RuleUsage>,
    listener_list: &[Listener],
    reviewed: &std::collections::HashMap<String, (String, String)>,
) -> Vec<ui::RuleRow> {
    rules
        .into_iter()
        .map(|rule| {
            let usage = all_usage
                .get(&rule.name)
                .or_else(|| all_usage.get(&disp_key(&rule.display_name, &rule.direction)))
                .cloned();
            let flags = baseline_checks::flags_for(&rule);
            let seen_apps: Vec<String> = usage
                .as_ref()
                .map(|u| {
                    let mut names = BTreeSet::new();
                    for (path, _hits) in u.apps.iter().take(8) {
                        let ident = app_identity::identify(path);
                        if ident.company.is_empty() {
                            names.insert(ident.friendly_name);
                        } else {
                            names.insert(format!("{} ({})", ident.friendly_name, ident.company));
                        }
                    }
                    names.into_iter().collect()
                })
                .unwrap_or_default();
            let listening = listeners::listeners_for_rule(&rule, listener_list);
            let target_enabled = rule.is_enabled();
            let target_scopes =
                crate::model::ScopeSet::from_rule(&rule, &crate::model::vocabulary());
            // a review attests to a specific definition: on fingerprint
            // mismatch the mark goes stale and the rule resurfaces
            let review = match reviewed.get(&rule.name) {
                Some((fp, at)) if *fp == rule.fingerprint() => ui::ReviewState::Yes(at.clone()),
                Some((_, at)) => ui::ReviewState::Stale(at.clone()),
                None => ui::ReviewState::No,
            };
            ui::RuleRow {
                rule,
                // Windows ingests events: every rule's traffic is measured,
                // even when the answer is none.
                hits: ui::Hits::Measured(usage),
                flags,
                seen_apps,
                listening,
                target_enabled,
                target_scopes,
                reviewed: review,
            }
        })
        .collect()
}

/// Default/system-filter buckets ("default:<origin>") as report rows.
fn build_unmatched(store: &Store) -> Result<Vec<UnmatchedRow>> {
    let labels = store.bucket_labels().unwrap_or_default();
    Ok(store
        .unmatched_usage()?
        .into_iter()
        .map(|usage| {
            let origin = usage
                .rule_id
                .strip_prefix("default:")
                .unwrap_or(&usage.rule_id);
            let label = labels
                .get(&usage.rule_id)
                .cloned()
                .unwrap_or_else(|| origin.to_string());
            UnmatchedRow {
                filter_name: describe_origin(&label),
                usage,
            }
        })
        .collect())
}

/// Instant startup: build a result from the cached rule set + whatever the
/// store already holds, without the (slow) live rule enumeration. Returns
/// None if there's no cache yet. A full analyze() refresh follows.
///
/// Windows-only: on Linux the UI reads counters through `linux::bridge`,
/// where reading them *is* the fast path and there is nothing to cache.
#[cfg(not(target_os = "linux"))]
pub fn quick_cached_result(db_path: &Path) -> Option<AnalysisResult> {
    let rules = firewall_rules::load_rules_cache()?;
    let store = Store::open(db_path).ok()?;
    let all_usage = store.all_usage().ok()?;
    // sockets and profiles in one PowerShell process, without the rules
    let extras = firewall_rules::host_extras();
    let listener_list = extras
        .as_ref()
        .and_then(|e| e.listeners.clone())
        .unwrap_or_default();
    let reviewed = store.load_reviewed().unwrap_or_default();
    let mut rows = build_rows(rules, &all_usage, &listener_list, &reviewed);
    let unmatched = build_unmatched(&store).unwrap_or_default();
    let (stance, default_rows) = default_inbound(extras.as_ref());
    rows.extend(default_rows);
    Some(AnalysisResult {
        rows,
        ctx: ui::AuditContext {
            hostname: hostname(),
            backend: "wfp".into(),
            auditing_active: true,
            collection_started: store.get_meta("collection_started").ok().flatten(),
            collection_resumed: store.get_meta("collection_resumed").ok().flatten(),
            last_ingest: store.get_meta("last_ingest").ok().flatten(),
            events_processed: 0,
            unmatched_events: 0,
            note: "Showing cached rules — refreshing from Windows…".into(),
            default_inbound: stance,
        },
        unmatched,
        listeners: listener_list,
    })
}

/// The rule table without any usage data — for the first-run screen before
/// auditing is enabled (rules + scope + current listeners are still useful).
#[cfg(not(target_os = "linux"))]
pub fn rules_only(db_path: &Path, progress: &dyn Fn(&str)) -> Result<AnalysisResult> {
    progress("Enumerating firewall rules and listening sockets…");
    let mut snap = firewall_rules::host_snapshot().context("enumerating firewall rules")?;
    let rules = std::mem::take(&mut snap.rules);
    firewall_rules::save_rules_cache(&rules);
    let listeners = snap.listeners.take().unwrap_or_default();
    // Evidence already ingested outlives the audit policy that produced it.
    // Someone who audited for a fortnight and then turned auditing off is
    // not back at an empty first run, and showing zeroes there would invite
    // deleting rules on evidence that says nothing of the sort.
    let store = Store::open(db_path).ok();
    let usage = store
        .as_ref()
        .and_then(|s| s.all_usage().ok())
        .unwrap_or_default();
    let reviewed = store
        .as_ref()
        .and_then(|s| s.load_reviewed().ok())
        .unwrap_or_default();
    let mut rows = build_rows(rules, &usage, &listeners, &reviewed);
    // The default stance does not depend on evidence, so it is known on the
    // first-run screen too — before any auditing has been enabled.
    let (stance, default_rows) = default_inbound(Some(&snap));
    rows.extend(default_rows);
    Ok(AnalysisResult {
        rows,
        ctx: ui::AuditContext {
            hostname: hostname(),
            backend: "wfp".into(),
            auditing_active: false,
            collection_started: None,
            collection_resumed: None,
            last_ingest: None,
            events_processed: 0,
            unmatched_events: 0,
            note: String::new(),
            default_inbound: stance,
        },
        unmatched: Vec::new(),
        listeners,
    })
}

/// Full run: ingest new events since the checkpoint, aggregate, and build
/// the report rows. Auditing must already be enabled.
pub fn analyze(db_path: &Path, progress: &dyn Fn(&str)) -> Result<AnalysisResult> {
    let store = Store::open(db_path)?;
    let mut note = String::new();

    if store.checkpoint_record_id()?.is_none() {
        // no checkpoint (first run, or an auto-reset after a model change):
        // adopt whatever history the log still holds, but don't clobber an
        // existing collection-start time
        if store.get_meta("collection_started")?.is_none() {
            store.set_meta(
                "collection_started",
                &event_query::first_event_time()?.unwrap_or_else(now_iso),
            )?;
        }
    }

    let checkpoint = store.checkpoint_record_id()?;
    // The PowerShell snapshot (rules, interfaces, sockets, profiles) is most
    // of the wall time; the native WFP filter enumeration and the device map
    // need none of it, so they run while it does.
    progress("Loading firewall rules, sockets and profiles…");
    let (snap, pseudo, device_map) = std::thread::scope(|s| {
        let snap = s.spawn(firewall_rules::host_snapshot);
        progress("Enumerating WFP filters…");
        let pseudo = wfp_pseudo_rules();
        let device_map = app_identity::device_path_map();
        progress("Waiting for firewall rules…");
        let snap = snap
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("rule enumeration thread panicked")));
        (snap, pseudo, device_map)
    });
    let mut snap = snap.context("enumerating firewall rules")?;
    let mut rules = std::mem::take(&mut snap.rules);
    firewall_rules::save_rules_cache(&rules);
    rules.extend(pseudo);
    let now = now_iso();
    store.snapshot_rules(&rules, &now)?;

    // coverage-gap check: if the channel's oldest surviving record is past
    // our checkpoint, records in between are gone (log rollover / cleared
    // log). Worded as a gap, not asserted as rollover — an auditing-off
    // period looks identical from here.
    if let (Some(cp), Ok(Some(oldest))) = (checkpoint, event_query::oldest_record_id()) {
        if oldest > cp + 1 {
            note = format!(
                "Possible coverage gap: the Security log's oldest surviving record ({oldest}) \
                 is past the last checkpoint ({cp}) — log rollover, a cleared log, or a period \
                 with auditing disabled. Consider a larger log or more frequent runs. {note}"
            );
        }
    }

    // Attribution model (established from the on-device support export):
    // Windows' FilterOrigin names the *decisive* filter, which for allowed
    // traffic is frequently a system default (mDNS/UDP-5353 and ICMP pings
    // arrive with FilterOrigin "Unknown"), not the user's rule. So we
    // attribute by *scope*: credit every rule whose direction + protocol +
    // local/remote port + program the connection satisfies. One connection
    // can credit several overlapping rules — correct for "is this rule
    // exercised". FilterOrigin is used only to label events that match no
    // rule scope (pure default/system traffic) in the Unattributed panel.
    let scope_index = crate::scope::ScopeIndex::build(&rules, &crate::model::vocabulary());
    let iface_profiles = std::mem::take(&mut snap.iface_profiles);

    // everything from here to the checkpoint advance is one transaction:
    // a crash rolls back cleanly and a rerun re-ingests without double-count
    store.begin()?;

    progress("Ingesting Security log events…");
    let mut events_processed: u64 = 0;
    let mut unmatched_events: u64 = 0;
    let mut max_record_id: Option<u64> = None;
    // The first write that failed, if any: (record id, why). The whole
    // ingest is one transaction, so one failed event means the batch is
    // rolled back and the checkpoint stays put — the run is retried intact
    // next time rather than stepping over evidence that was never stored.
    let mut failed: Option<(u64, String)> = None;
    // human labels for the default/system buckets, keyed by their rule_id
    let mut bucket_labels: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    let ingest = event_query::query_events(checkpoint, |ev| {
        events_processed += 1;
        if max_record_id.is_none_or(|m| ev.record_id > m) {
            max_record_id = Some(ev.record_id);
        }
        let app = app_identity::normalize_path(&ev.application, &device_map);
        let conn = crate::scope::Conn::from_event(&ev, &app, &iface_profiles);
        let profile = conn.profile.label();
        let matched = scope_index.matching_rules(&conn);
        if matched.is_empty() {
            // no rule's scope covers this connection — a default/system
            // filter allowed/blocked it. Bucket by FilterOrigin.
            unmatched_events += 1;
            let origin = ev.filter_origin.as_deref().unwrap_or("Unknown").trim();
            let origin = if origin.is_empty() { "Unknown" } else { origin };
            let bucket = format!("default:{origin}");
            bucket_labels
                .entry(bucket.clone())
                .or_insert_with(|| origin.to_string());
            if let Err(e) = store.record_event(&bucket, &ev, &app, profile) {
                failed.get_or_insert((ev.record_id, format!("{e:#}")));
            }
        } else {
            // credit every rule whose scope this connection matches
            for rule_name in matched {
                if let Err(e) = store.record_event(rule_name, &ev, &app, profile) {
                    failed.get_or_insert((ev.record_id, format!("{e:#}")));
                }
            }
        }
    });
    let skipped = match ingest {
        Ok(n) => n,
        Err(e) => {
            let _ = store.rollback();
            return Err(e).context("querying Security log");
        }
    };
    // A dropped event is missing security evidence, and the checkpoint
    // would have advanced past it — it could never be re-read. Refuse the
    // batch instead: nothing is committed, the checkpoint does not move, and
    // the next run re-ingests from exactly where this one started.
    if let Some((record_id, why)) = failed {
        let _ = store.rollback();
        return Err(anyhow::anyhow!(
            "a Security-log event (record {record_id}) could not be stored, so this run was \
             discarded rather than skipping it — the counts are unchanged and the next run \
             re-reads from the same point. Cause: {why}"
        ));
    }
    if skipped > 0 {
        // the checkpoint advances past these, so flag them rather than let
        // them vanish from the counts unseen
        errln!("warning: {skipped} matched events could not be parsed and were skipped");
        note = format!(
            "{skipped} Security-log event(s) matched the audit filter but could not be \
             parsed — they are not reflected in the counts below. {note}"
        );
    }

    // advance the cursor to the newest record processed; the query resumes
    // strictly after it, so nothing is re-read or skipped
    if let Some(id) = max_record_id {
        store.set_checkpoint_record_id(id)?;
    } else if checkpoint.is_none() {
        // no matching events at all: anchor at the channel tail so a later
        // run doesn't rescan the whole log
        let start = event_query::newest_record_id()?.unwrap_or(0);
        store.set_checkpoint_record_id(start)?;
    }
    store.set_meta("last_ingest", &now)?;
    store.commit()?;

    // ---- report ----
    progress("Building report…");
    let listener_list = snap.listeners.take().unwrap_or_default();
    // persist bucket labels so they survive across runs
    for (id, label) in &bucket_labels {
        let _ = store.set_bucket_label(id, label);
    }
    let all_usage = store.all_usage()?;
    let reviewed = store.load_reviewed().unwrap_or_default();
    let mut rows = build_rows(rules, &all_usage, &listener_list, &reviewed);
    let unmatched = build_unmatched(&store)?;
    let (stance, default_rows) = default_inbound(Some(&snap));
    rows.extend(default_rows);

    let ctx = ui::AuditContext {
        hostname: hostname(),
        // The Windows evidence layer is always WFP — there is no other
        // backend to detect here, unlike Linux.
        backend: "wfp".into(),
        auditing_active: true,
        collection_started: store.get_meta("collection_started")?,
        collection_resumed: store.get_meta("collection_resumed")?,
        last_ingest: store.get_meta("last_ingest")?,
        events_processed,
        unmatched_events,
        note,
        default_inbound: stance,
    };

    Ok(AnalysisResult {
        rows,
        ctx,
        unmatched,
        listeners: listener_list,
    })
}

#[cfg(test)]
mod export_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_policy::ProfileStance;

    fn scratch_store(tag: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("fb-stamp-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::open(&dir.join("t.db")).unwrap()
    }

    const DEC24: &str = "2026-12-24T13:10:00Z";
    const DEC27: &str = "2026-12-27T09:00:00Z";

    /// #85: a first enable records the start and nothing else.
    #[test]
    fn a_fresh_enable_stamps_started_only() {
        let store = scratch_store("fresh");
        stamp_collection_start(&store, false, DEC24).unwrap();
        assert_eq!(
            store.get_meta("collection_started").unwrap().as_deref(),
            Some(DEC24)
        );
        assert_eq!(store.get_meta("collection_resumed").unwrap(), None);
    }

    /// Enabling again while auditing is on is not a gap.
    #[test]
    fn enabling_while_on_changes_nothing() {
        let store = scratch_store("on");
        stamp_collection_start(&store, false, DEC24).unwrap();
        stamp_collection_start(&store, true, DEC27).unwrap();
        assert_eq!(
            store.get_meta("collection_started").unwrap().as_deref(),
            Some(DEC24)
        );
        assert_eq!(store.get_meta("collection_resumed").unwrap(), None);
    }

    /// #85: an off/on cycle keeps the first start and records the resume.
    #[test]
    fn an_off_on_cycle_records_the_resume() {
        let store = scratch_store("cycle");
        stamp_collection_start(&store, false, DEC24).unwrap();
        stamp_collection_start(&store, false, DEC27).unwrap();
        assert_eq!(
            store.get_meta("collection_started").unwrap().as_deref(),
            Some(DEC24)
        );
        assert_eq!(
            store.get_meta("collection_resumed").unwrap().as_deref(),
            Some(DEC27)
        );
    }

    /// A host whose audit policy the test switches, and which `enable`
    /// switches on the way the real one does.
    struct FakeHost {
        on: std::cell::Cell<bool>,
    }

    impl CollectionHost for FakeHost {
        fn query_audit_state(&self) -> Result<audit_control::AuditState> {
            let on = self.on.get();
            Ok(audit_control::AuditState {
                success: on,
                failure: on,
            })
        }
        fn enable_auditing(&self) -> Result<()> {
            self.on.set(true);
            Ok(())
        }
        fn security_log_max_bytes(&self) -> Result<u64> {
            Ok(u64::MAX)
        }
        fn set_security_log_max_bytes(&self, _bytes: u64) -> Result<()> {
            Ok(())
        }
        fn newest_record_id(&self) -> Result<Option<u64>> {
            Ok(Some(1))
        }
        fn enumerate_rules(&self) -> Result<Vec<crate::model::RuleInfo>> {
            Ok(Vec::new())
        }
    }

    fn scratch_db(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fb-enable-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("t.db")
    }

    /// #85: the resume is judged on the audit state from before the enable
    /// turned auditing on — reading it afterwards would see every enable as
    /// continuous.
    #[test]
    fn enable_after_an_off_period_records_the_resume() {
        let db = scratch_db("cycle");
        let host = FakeHost {
            on: std::cell::Cell::new(false),
        };
        enable_collection_on(&host, &db, &|_| {}).unwrap();
        let store = Store::open(&db).unwrap();
        let started = store.get_meta("collection_started").unwrap();
        assert!(started.is_some());
        assert_eq!(store.get_meta("collection_resumed").unwrap(), None);

        host.on.set(false); // Stop, --restore-audit or a GPO refresh
        enable_collection_on(&host, &db, &|_| {}).unwrap();
        assert_eq!(store.get_meta("collection_started").unwrap(), started);
        assert!(store.get_meta("collection_resumed").unwrap().is_some());
    }

    /// Enabling while auditing is already on is not a resume.
    #[test]
    fn enable_while_on_records_no_resume() {
        let db = scratch_db("on");
        let host = FakeHost {
            on: std::cell::Cell::new(false),
        };
        enable_collection_on(&host, &db, &|_| {}).unwrap();
        enable_collection_on(&host, &db, &|_| {}).unwrap();
        let store = Store::open(&db).unwrap();
        assert_eq!(store.get_meta("collection_resumed").unwrap(), None);
    }

    /// A failed profile read is an unknown stance with no rows — never a
    /// claimed block.
    #[test]
    fn no_profiles_means_no_default_rows() {
        let (stance, rows) = default_inbound_from(None);
        assert!(stance.is_none());
        assert!(rows.is_empty());
    }

    #[test]
    fn profiles_become_one_default_row_per_verdict() {
        let p = |name: &str, enabled: &str| ProfileStance {
            name: name.into(),
            enabled: enabled.into(),
            inbound: "Block".into(),
        };
        let profiles = [
            p("Domain", "True"),
            p("Private", "True"),
            p("Public", "False"),
        ];
        let (stance, rows) = default_inbound_from(Some(&profiles));
        assert_eq!(stance.expect("a stance").headline, "Varies by profile");
        assert_eq!(rows.len(), 2);
        assert!(rows
            .iter()
            .all(|r| matches!(r.hits, crate::ui::Hits::Unmeasured)));
    }

    const RULE: &str = r#"{"Name":"{a}","DisplayName":"Remote Desktop","Description":null,
        "Enabled":"True","Direction":"Inbound","Action":"Allow","Profile":"Any","Group":null,
        "Program":null,"Protocol":"TCP","LocalPort":"3389","RemotePort":"Any","Service":null,
        "RemoteAddress":"Any","PolicyStoreSource":"PersistentStore",
        "PolicyStoreSourceType":"Local"}"#;

    /// What `analyze` does with the one PowerShell answer: rules, interface
    /// profiles, sockets and the default-inbound rows all come out of it.
    #[test]
    fn one_snapshot_feeds_rules_sockets_and_default_rows() {
        let json = format!(
            r#"{{"Rules":[{RULE}],"Ifaces":[{{"Index":4,"Cat":"Public"}}],
                "Listeners":[{{"Proto":"TCP","LocalAddress":"0.0.0.0","LocalPort":3389,
                    "Pid":1100,"ProcessName":"svchost","ProcessPath":"svchost.exe"}}],
                "Profiles":[{{"Name":"Domain","Enabled":"True","Inbound":"Block"}},
                    {{"Name":"Public","Enabled":"False","Inbound":"Block"}}]}}"#
        );
        let snap = firewall_rules::parse_snapshot(&json).expect("parses");
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(
            snap.iface_profiles.get(&4),
            Some(&crate::scope::Profile::Public)
        );
        assert_eq!(snap.listeners.as_ref().map(|l| l.len()), Some(1));
        let (stance, rows) = default_inbound_from(snap.stances.as_deref());
        assert_eq!(stance.expect("a stance").headline, "Varies by profile");
        assert_eq!(rows.len(), 2);
    }

    /// A fragment that threw comes back null: the rules still reach the
    /// report, and the stance is unknown rather than an assumed block.
    #[test]
    fn a_failed_optional_section_leaves_rules_and_no_default_rows() {
        let json =
            format!(r#"{{"Rules":[{RULE}],"Ifaces":null,"Listeners":null,"Profiles":null}}"#);
        let snap = firewall_rules::parse_snapshot(&json).expect("parses");
        assert_eq!(snap.rules.len(), 1);
        assert!(snap.listeners.is_none());
        let (stance, rows) = default_inbound_from(snap.stances.as_deref());
        assert!(stance.is_none() && rows.is_empty());
    }

    /// `analyze` pays for one PowerShell process, not four: the script it
    /// runs reads every section, and only the rules may fail the call.
    #[test]
    fn the_analysis_script_reads_every_section_in_one_process() {
        let s = firewall_rules::snapshot_script(true);
        assert!(s.contains(firewall_rules::RULES_PS));
        for frag in [
            firewall_rules::IFACES_PS,
            listeners::LISTENERS_PS,
            crate::default_policy::PROFILES_PS,
        ] {
            assert!(
                s.contains(&format!("try {{{frag}}} catch")),
                "every optional section must be read, guarded"
            );
        }
    }

    /// The CLI phases `analyze` reports carry elapsed time, so one run is
    /// its own profile (#43).
    #[test]
    fn analysis_progress_is_timed() {
        let line = crate::progress_line(std::time::Duration::from_millis(11_200), "Snapshot");
        assert_eq!(line, "[ 11.2s] Snapshot");
    }
}
