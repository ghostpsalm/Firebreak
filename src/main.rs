// First, so its output macros are in scope in every module below.
#[macro_use]
mod console;

mod app_identity;
mod audit_control;
mod baseline_checks;
mod cli;
mod collect;
mod default_policy;
mod desktop;
mod elevation;
mod event_query;
mod filter_map;
mod firewall_rules;
#[cfg(target_os = "linux")]
mod linux;
mod listeners;
mod model;
mod pipeline;
mod preview;
mod review;
mod scope;
mod secure_dir;
mod store;
mod support;
mod syspath;
mod telemetry;
mod theme;
mod time_util;
mod ui;
mod update;
mod winhttp;
mod winpriv;

use anyhow::{bail, Context, Result};

use store::Store;

struct Args {
    collect: Option<Option<std::path::PathBuf>>,
    enable_only: bool,
    no_ui: bool,
    dump_filters: bool,
    export_support: bool,
    ui_preview: bool,
    restore_audit: bool,
    reset: bool,
    update: bool,
    check_update: bool,
    install_desktop: bool,
    uninstall_desktop: bool,
    review: Option<std::path::PathBuf>,
    db_path: std::path::PathBuf,
    /// `--telemetry <on|off|status|preview>`, when given.
    telemetry: Option<String>,
    /// `--no-telemetry`: suppress the ping for this run only, without
    /// changing the stored answer.
    no_telemetry: bool,
    /// `status`: collection state, with an exit code to match.
    status: bool,
    /// `rules`, and its filters.
    rules: bool,
    rules_filter: cli::RulesFilter,
    /// `--json` on `status`, `rules` or `report`.
    json: bool,
    /// The word `report`, as opposed to `--no-ui`. Both set `no_ui`, but
    /// only the new spelling promises the run cannot change the host.
    report_cmd: bool,
}

/// Windows parses through `launch`, which also reads the relay argument.
#[cfg(not(windows))]
fn parse_args() -> Args {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from(args_iter: impl Iterator<Item = String>) -> Args {
    let mut args = Args {
        collect: None,
        enable_only: false,
        no_ui: false,
        dump_filters: false,
        export_support: false,
        ui_preview: false,
        restore_audit: false,
        reset: false,
        update: false,
        check_update: false,
        install_desktop: false,
        uninstall_desktop: false,
        review: None,
        db_path: store::default_db_path(),
        telemetry: None,
        status: false,
        rules: false,
        rules_filter: cli::RulesFilter::default(),
        json: false,
        report_cmd: false,
        no_telemetry: false,
    };
    let mut it = args_iter.peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            // Commands (#32). Most are names for the long-standing flags, and
            // both spellings stay valid so nothing that scripts the flags
            // breaks.
            "status" => args.status = true,
            "rules" => args.rules = true,
            "--json" => args.json = true,
            "--unused" => args.rules_filter.unused = true,
            "--enabled" => args.rules_filter.enabled = true,
            "--direction" => match it.next().as_deref().and_then(cli::Direction::parse) {
                Some(d) => args.rules_filter.direction = Some(d),
                None => {
                    errln!("--direction takes in or out");
                    std::process::exit(2);
                }
            },
            "--enable-only" | "enable" => args.enable_only = true,
            "--collect" | "collect" => {
                // optional path; default lands on the Desktop. Only consume
                // the next token as the path if it isn't itself a flag —
                // `--collect --enable-only` must leave --enable-only for the
                // loop, not silently swallow it.
                let path = it.peek().filter(|p| !p.starts_with("--")).is_some();
                args.collect = Some(if path {
                    it.next().map(Into::into)
                } else {
                    None
                });
            }
            "--no-ui" => args.no_ui = true,
            "report" => {
                args.no_ui = true;
                args.report_cmd = true;
            }
            "--dump-filters" => args.dump_filters = true,
            "--export-support" => args.export_support = true,
            "--ui-preview" => args.ui_preview = true,
            "--restore-audit" | "restore" => args.restore_audit = true,
            "--update" => args.update = true,
            "--check-update" => args.check_update = true,
            "--install-desktop" => args.install_desktop = true,
            "--uninstall-desktop" => args.uninstall_desktop = true,
            // `review <bundle>` is the CLI form, so it prints rather than
            // opening a window; `--review <bundle>` keeps its old meaning.
            "--review" | "review" => match it.peek().filter(|p| !p.starts_with("--")) {
                Some(_) => {
                    args.no_ui |= a == "review";
                    args.review = it.next().map(Into::into);
                }
                None => {
                    errln!("--review requires the path to a bundle (.zip)");
                    std::process::exit(2);
                }
            },
            "--reset" => args.reset = true,
            "--no-telemetry" => args.no_telemetry = true,
            "--telemetry" => match it.peek().filter(|p| !p.starts_with("--")) {
                Some(_) => args.telemetry = it.next(),
                None => {
                    errln!("--telemetry requires on, off, status or preview");
                    std::process::exit(2);
                }
            },
            "--db" => match it.peek().filter(|p| !p.starts_with("--")) {
                Some(_) => args.db_path = it.next().unwrap().into(),
                None => {
                    // covers both a missing value and a following flag
                    // (`--db --no-ui` must not treat "--no-ui" as a path)
                    errln!("--db requires a path argument");
                    std::process::exit(2);
                }
            },
            // Answered here, before any privilege check or store access, so
            // it needs neither on either platform (#42).
            "--version" | "-V" => {
                outln!("{}", version_line());
                std::process::exit(0);
            }
            "--help" | "-h" => {
                outln!("{}", help(cfg!(target_os = "linux")));
                std::process::exit(0);
            }
            other => {
                errln!("unknown argument: {other} (see --help)");
                std::process::exit(2);
            }
        }
    }
    if let Err(msg) = check_combination(&args) {
        errln!("{msg} (see --help)");
        std::process::exit(2);
    }
    args
}

/// `--help`, for the platform it runs on. Both texts are built on every host
/// so a Linux test run checks the Windows one too, and neither reads as dead.
fn help(linux: bool) -> String {
    if linux {
        return LINUX_HELP.into();
    }
    WINDOWS_HELP.into()
}

/// The telemetry section, shared word for word: both platforms send the
/// same payload, so they describe it the same way.
macro_rules! telemetry_help {
    () => {
        "TELEMETRY (both platforms, off until you say otherwise):\n\
    \x20 Firebreak can send one anonymous ping a day so its author knows\n\
    \x20 which systems to support. It is opt-in: nothing is sent until you\n\
    \x20 answer yes, the window asks once, and a headless run never asks and\n\
    \x20 never sends unless --telemetry on was run here.\n\
    \x20 Sent:   OS and version, CPU architecture, firewall backend, board\n\
    \x20         manufacturer, Firebreak's version, a rotating random install\n\
    \x20         ID, and which features have been used.\n\
    \x20 Never:  hostnames, usernames, rule names, addresses, ports, file\n\
    \x20         paths, serial numbers, or anything read out of your firewall.\n\
    \x20 Your IP is not in the message, but the server sees it as any website\n\
    \x20 would; it is stored only as a coarse network prefix, never in full.\n\
    \x20 --telemetry status   what is stored and whether pings are on\n\
    \x20 --telemetry preview  print the exact JSON that would be sent\n\
    \x20 --telemetry on|off   answer, or change the answer, at any time\n\
    \x20 --no-telemetry       skip the ping for this run only\n\
    \x20 Setting FIREBREAK_NO_TELEMETRY=1 disables it everywhere, and no\n\
    \x20 prompt is ever shown.\n\n"
    };
}

const WINDOWS_HELP: &str = concat!(
    "Firebreak — Observe first. Enforce with confidence.\n\
    Firewall rule-usage auditor for Windows and Linux.\n\n\
    USAGE:\n\
    \x20 firebreak                 open the window\n\
    \x20 firebreak <COMMAND> [OPTIONS]\n\
    \x20 firebreak --version, -V   print the version and exit. Needs no\n\
    \x20                           privileges on either platform.\n\n\
    COMMANDS (both platforms; each also has its older flag spelling):\n\
    \x20 status [--json]           is this host collecting, since when, and\n\
    \x20                           where the data lives. Reads only.\n\
    \x20 rules [--unused] [--direction in|out] [--enabled] [--json]\n\
    \x20                           one rule per line with its hits; ? = could\n\
    \x20                           not be measured, which is not zero. --unused\n\
    \x20                           is the report's disable-candidate list.\n\
    \x20 report [--json]           the full text report      (= --no-ui)\n\
    \x20 enable                    start collecting          (= --enable-only)\n\
    \x20 restore                   undo enable               (= --restore-audit)\n\
    \x20 collect [path]            write an audit bundle     (= --collect)\n\
    \x20 review <bundle>           print a bundle's report   (= --review --no-ui)\n\
    \x20 Only enable and restore change the host, and no command edits a\n\
    \x20 firewall rule. Progress goes to stderr; stdout is the answer.\n\
    \x20 Exit codes: 0 ok, 1 error, 2 bad usage, 3 status/report on a host\n\
    \x20 that is not collecting.\n\n\
    ON LINUX: runs as root and opens the same window as Windows;\n\
    \x20 --no-ui prints the rule-usage report and exits instead.\n\
    \x20 ufw       the kernel already counts every rule, so there is nothing\n\
    \x20           to enable and no waiting period — the first run answers.\n\
    \x20 firewalld its nftables table is owner-locked and carries no counters,\n\
    \x20           so --enable-only installs Firebreak's own shadow counter\n\
    \x20           table and --restore-audit removes it again. A plain run\n\
    \x20           never instruments the host.\n\
    \x20 nftables  reads each rule's own counter, where the ruleset has one.\n\
    \x20           --enable-only adds counters to the rules that don't (the\n\
    \x20           ruleset is backed up first and every edit verified);\n\
    \x20           --restore-audit puts the ruleset back.\n\
    \x20 --reset   clear collected totals and start counting over.\n\
    \x20 --collect [path]  write a portable audit bundle (rules + the totals\n\
    \x20                   counted so far) for review on another machine.\n\
    \x20 --db      database path (default /var/lib/firebreak/firebreak.db)\n\
    \x20 The remaining options below are Windows-only.\n\n\
    ON WINDOWS:\n\
    Run without arguments for the app: it boots to the rule table, offers an\n\
    'Enable connection auditing' button on first run, and on later runs\n\
    ingests new 5156/5157 events and correlates them to firewall rules.\n\
    Everything except --help and --version runs elevated. Started from an\n\
    unelevated shell, it asks for elevation (UAC) and relays the elevated\n\
    run's output and exit code back to that shell.\n\n\
    COLLECTION:\n\
    \x20 --collect [path]  export an offline audit bundle (rules + network\n\
    \x20                   profiles + filtered Security events) as a .zip for\n\
    \x20                   review on another Windows machine. Default: the\n\
    \x20                   Desktop.\n\
    \x20 --enable-only     enable connection auditing, snapshot the rule set,\n\
    \x20                   and exit without opening the UI. Records the prior\n\
    \x20                   audit state first so --restore-audit can undo it.\n\
    \x20                   Use to start the collection clock on a host you'll\n\
    \x20                   analyze later. Read-only apart from the audit policy\n\
    \x20                   and Security log size.\n\
    \x20 --restore-audit   restore the audit policy and Security log size\n\
    \x20                   recorded before Firebreak first changed them.\n\
    \x20                   Collected usage data is left untouched.\n\n\
    ANALYSIS:\n\
    \x20 --no-ui           ingest new events and print a text report to the\n\
    \x20                   terminal instead of opening the UI. Changes neither\n\
    \x20                   firewall rules nor the audit policy: if auditing is\n\
    \x20                   off it says so, reports what exists, and exits 3.\n\
    \x20 --reset           clear collected usage and the ingestion checkpoint;\n\
    \x20                   the next run re-scans the whole Security log.\n\
    \x20 --db <path>       database path\n\
    \x20                   (default %ProgramData%\\firebreak\\firebreak.db)\n\n\
    DIAGNOSTICS:\n\
    \x20 --dump-filters    dump the live WFP filter table (filter id, name,\n\
    \x20                   provider data) for verifying filter->rule mapping.\n\
    \x20 --export-support  write a diagnostic bundle to the Desktop: audit\n\
    \x20                   state, rules, filters, and an event attribution\n\
    \x20                   probe. Review/redact before sharing.\n\
    \x20 --ui-preview      open the UI with mock data (unprivileged on Linux).\n\n\
    REVIEW:\n\
    \x20 --review <path>   open an audit bundle collected elsewhere. Read-only:\n\
    \x20                   it describes another machine, so nothing in that\n\
    \x20                   window can change this host's firewall. Needs no\n\
    \x20                   privileges on Linux. Add --no-ui for a text report.\n\
    \x20                   A Linux bundle opens on either platform; a Windows\n\
    \x20                   bundle carries a Security log, which only Windows\n\
    \x20                   can replay, so it opens only on Windows.\n\n\
    DESKTOP (Linux):\n\
    \x20 --install-desktop install a desktop entry so Firebreak can be started\n\
    \x20                   from the application menu. It asks for authorisation\n\
    \x20                   at launch (pkexec) because the audit needs root.\n\
    \x20                   Run it once, as root, from wherever the binary lives.\n\
    \x20 --uninstall-desktop  remove that entry again.\n\n\
    UPDATES (both platforms):\n\
    \x20 --check-update    report whether a newer release is published.\n\
    \x20 --update          download, verify and install the newest release.\n\
    \x20                   The download is checked against the pinned signing\n\
    \x20                   key and refused if it does not verify.\n\
    \x20                   Installed from a .deb, .rpm or Arch package, it\n\
    \x20                   only reports the release: apt, dnf or pacman owns\n\
    \x20                   the binary, so update through it instead.\n\n",
    telemetry_help!(),
    "EXAMPLES:\n\
    \x20 firebreak --enable-only      start collecting on a server, come back\n\
    \x20                              in a few weeks\n\
    \x20 firebreak --no-ui            quick text report over what's collected\n\
    \x20 firebreak --restore-audit    put the host's audit config back as found\n\n\
    Firewall rules are only ever modified from the UI (Apply, with a\n\
    restorable policy backup written first) — no CLI option changes rules."
);

const LINUX_HELP: &str = concat!(
    "Firebreak — Observe first. Enforce with confidence.\n\
    Firewall rule-usage auditor for Windows and Linux.\n\n\
    USAGE:\n\
    \x20 firebreak                 open the window (runs as root)\n\
    \x20 firebreak <COMMAND> [OPTIONS]\n\
    \x20 firebreak --version, -V   print the version and exit. Needs no\n\
    \x20                           privileges.\n\n\
    COMMANDS (each also has its older flag spelling):\n\
    \x20 status [--json]           is this host collecting, since when, and\n\
    \x20                           where the data lives. Reads only.\n\
    \x20 rules [--unused] [--direction in|out] [--enabled] [--json]\n\
    \x20                           one rule per line with its hits; ? = could\n\
    \x20                           not be measured, which is not zero. --unused\n\
    \x20                           is the report's disable-candidate list.\n\
    \x20 report [--json]           the full text report      (= --no-ui)\n\
    \x20 enable                    start collecting          (= --enable-only)\n\
    \x20 restore                   undo enable               (= --restore-audit)\n\
    \x20 collect [path]            write an audit bundle     (= --collect)\n\
    \x20 review <bundle>           print a bundle's report   (= --review --no-ui)\n\
    \x20 Only enable and restore change the host, and no command edits what a\n\
    \x20 firewall rule matches. Progress goes to stderr; stdout is the answer.\n\
    \x20 Exit codes: 0 ok, 1 error, 2 bad usage, 3 status/report on a host\n\
    \x20 that is not collecting.\n\n\
    ON LINUX: runs as root; without it process attribution would silently\n\
    shrink, so Firebreak refuses instead. Evidence is each rule's kernel\n\
    packet counter, read from whichever backend is active:\n\
    \x20 ufw       the kernel already counts every rule, so there is nothing\n\
    \x20           to enable and no waiting period — the first run answers.\n\
    \x20 firewalld its nftables table is owner-locked and carries no counters,\n\
    \x20           so Firebreak counts through a shadow table of its own.\n\
    \x20 nftables  reads each rule's own counter, where the ruleset has one.\n\n\
    COLLECTION:\n\
    \x20 --enable-only     start counting and exit without opening the window.\n\
    \x20                   ufw: nothing to do, its counters always run.\n\
    \x20                   firewalld: installs Firebreak's shadow counter\n\
    \x20                   table, which carries no verdicts and so changes no\n\
    \x20                   packet's fate. A plain run never installs it.\n\
    \x20                   nftables: adds a counter to every rule that lacks\n\
    \x20                   one. The ruleset is backed up first and every edit\n\
    \x20                   verified, or the whole edit is rolled back.\n\
    \x20 --restore-audit   undo --enable-only: removes the shadow table\n\
    \x20                   (firewalld) or puts back the ruleset recorded before\n\
    \x20                   the counters were added (nftables). Collected totals\n\
    \x20                   are kept.\n\
    \x20 --collect [path]  write a portable audit bundle (rules + the totals\n\
    \x20                   counted so far) for review on another machine.\n\n\
    ANALYSIS:\n\
    \x20 --no-ui           print the rule-usage report instead of opening the\n\
    \x20                   window. Changes no counter and no rule; if the host\n\
    \x20                   is not collecting it says so, reports what exists,\n\
    \x20                   and exits 3.\n\
    \x20 --reset           clear collected totals and start counting over.\n\
    \x20 --db <path>       database path\n\
    \x20                   (default /var/lib/firebreak/firebreak.db)\n\
    \x20 --ui-preview      open the window with mock data (unprivileged).\n\n\
    REVIEW:\n\
    \x20 --review <path>   open an audit bundle collected elsewhere. Read-only:\n\
    \x20                   it describes another machine, so nothing in that\n\
    \x20                   window can change this host's firewall. Needs no\n\
    \x20                   privileges. Add --no-ui for a text report. A Linux\n\
    \x20                   bundle opens here; a Windows bundle opens only on\n\
    \x20                   Windows, which is the only place it can be replayed.\n\n\
    DESKTOP:\n\
    \x20 --install-desktop install a desktop entry so Firebreak can be started\n\
    \x20                   from the application menu. It asks for authorisation\n\
    \x20                   at launch (pkexec) because the audit needs root.\n\
    \x20                   Run it once, as root, from wherever the binary lives.\n\
    \x20 --uninstall-desktop  remove that entry again.\n\n\
    UPDATES:\n\
    \x20 --check-update    report whether a newer release is published.\n\
    \x20 --update          download, verify and install the newest release.\n\
    \x20                   The download is checked against the pinned signing\n\
    \x20                   key and refused if it does not verify.\n\
    \x20                   Installed from a .deb, .rpm or Arch package, it\n\
    \x20                   only reports the release: apt, dnf or pacman owns\n\
    \x20                   the binary, so update through it instead.\n\n",
    telemetry_help!(),
    "EXAMPLES:\n\
    \x20 firebreak --enable-only      start collecting on a server, come back\n\
    \x20                              in a few weeks\n\
    \x20 firebreak status             is it still collecting, and since when\n\
    \x20 firebreak --no-ui            quick text report over what's collected\n\
    \x20 firebreak --restore-audit    remove what --enable-only added\n\n\
    Firewall rules are only ever modified from the window (Apply, with a\n\
    full config backup written first) — no CLI option changes rules."
);

/// Options that only make sense together are refused when they appear
/// apart, instead of being ignored. A script that asked for JSON and got
/// prose, or asked for `--unused` and got every rule, would read the wrong
/// answer without noticing.
fn check_combination(args: &Args) -> Result<(), String> {
    if args.rules_filter != cli::RulesFilter::default() && !args.rules {
        return Err("--unused, --enabled and --direction filter `rules`".into());
    }
    let report = args.no_ui && args.review.is_none();
    if args.json && !(args.status || args.rules || report) {
        return Err("--json applies to status, rules and report".into());
    }
    // `status` and `rules` are read-only by promise, and `--json` promises
    // that stdout is one JSON document. Either promise breaks if another mode
    // rides along: on Linux `status --json enable` would enable collection,
    // print prose and exit 0. The old flags keep their old tolerance of
    // being combined (`--enable-only --no-ui` still just enables), so
    // scripts written against them do not start failing.
    let other_modes = [
        args.enable_only,
        args.restore_audit,
        args.collect.is_some(),
        args.reset,
        args.review.is_some(),
        args.dump_filters,
        args.export_support,
        args.update || args.check_update,
        args.telemetry.is_some(),
        args.install_desktop || args.uninstall_desktop,
        args.ui_preview,
    ]
    .iter()
    .filter(|b| **b)
    .count();
    let strict = [
        args.status,
        args.rules,
        report && (args.json || args.report_cmd),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if strict > 0
        && (other_modes > 0
            || [args.status, args.rules, report]
                .iter()
                .filter(|b| **b)
                .count()
                > 1)
    {
        return Err("status, rules and report must be given on their own".into());
    }
    Ok(())
}

/// Errors are printed here rather than by returning them from `main`: std
/// would write them unfolded, past the console sink (#47). Same text, same
/// exit code.
fn main() {
    progress_clock();
    if let Err(e) = run() {
        console::err(&format!("Error: {e:?}\n"));
        std::process::exit(1);
    }
}

/// What `--version` prints: `firebreak <version> (<os>)`.
fn version_line() -> String {
    format!(
        "firebreak {} ({})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS
    )
}

impl Args {
    /// Whether this run ends in a window rather than printed output. Mirrors
    /// the order `run` and `run_windows` take, where a plain run (and
    /// anything no earlier branch claims) boots to the window.
    #[cfg(any(windows, test))]
    fn opens_window(&self) -> bool {
        if self.ui_preview {
            return true;
        }
        if self.review.is_some() {
            return !self.no_ui;
        }
        ![
            self.check_update || self.update,
            self.telemetry.is_some(),
            self.status,
            self.rules,
            self.dump_filters,
            self.export_support,
            self.collect.is_some(),
            self.restore_audit,
            self.reset,
            self.enable_only,
            self.no_ui,
        ]
        .contains(&true)
    }
}

/// What `run` does with this process on Windows, decided before anything
/// else happens. Kept apart from `run` so the decision is tested from
/// either host.
#[cfg(any(windows, test))]
enum Launch<'a> {
    /// Elevated already: go ahead.
    Run(Args),
    /// Unelevated: hand the run to an elevated copy and relay it.
    Relay { opens_window: bool },
    /// The elevated copy: attach to the caller's pipes, then parse `rest`.
    /// Parsed only after attaching, so even a usage error reaches the caller.
    Attach {
        name: &'a str,
        rest: &'a [std::ffi::OsString],
    },
    /// A relay argument in a process that is not elevated. It never
    /// relaunches again: it refuses.
    Refuse,
}

#[cfg(any(windows, test))]
fn launch(argv: &[std::ffi::OsString], elevated: bool) -> Launch<'_> {
    match elevation::split_relay_arg(argv) {
        Some(_) if !elevated => Launch::Refuse,
        Some((name, rest)) => Launch::Attach { name, rest },
        None => {
            // `--help`, `--version` and usage errors exit in here, unelevated.
            let args = parse_args_from(lossy(argv));
            if elevated {
                Launch::Run(args)
            } else {
                Launch::Relay {
                    opens_window: args.opens_window(),
                }
            }
        }
    }
}

#[cfg(any(windows, test))]
fn lossy(argv: &[std::ffi::OsString]) -> impl Iterator<Item = String> + '_ {
    argv.iter().map(|a| a.to_string_lossy().into_owned())
}

fn run() -> Result<()> {
    // `--help`, `--version` and usage errors are answered inside parsing and
    // exit there, unelevated. On Windows the binary is manifested asInvoker
    // for exactly that, so this gate is what keeps every other path elevated:
    // an unelevated process hands the run to an elevated copy and relays it,
    // and never reads or writes evidence itself (#42). It must stay ahead of
    // everything below it.
    #[cfg(windows)]
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(windows)]
    let args = match launch(&argv, elevation::is_elevated()) {
        Launch::Run(args) => args,
        Launch::Relay { opens_window } => {
            std::process::exit(elevation::run_elevated_relay(opens_window)?)
        }
        Launch::Attach { name, rest } => {
            elevation::attach_relay(name)?;
            parse_args_from(lossy(rest))
        }
        Launch::Refuse => bail!("{}", elevation::DECLINED),
    };
    #[cfg(not(windows))]
    let args = parse_args();
    run_with(args)
}

/// Everything after the launch gate, given the parsed arguments. Apart
/// from `run` so tests can drive it without the Windows elevation relay.
fn run_with(args: Args) -> Result<()> {
    if args.ui_preview {
        return preview::run();
    }

    // Clear a leftover image from a prior self-update. Both platforms leave
    // the old binary alongside the new one, so both have to sweep it — doing
    // this only on Windows left a stale copy on every updated Linux host.
    update::cleanup_old();

    // Reviewing a bundle describes another machine, so it needs neither
    // this host's firewall nor root — and must not touch either. Handled
    // before every platform branch for exactly that reason.
    if let Some(path) = &args.review {
        mark(&args.db_path, telemetry::Feature::Review);
        // Two formats, two readers (#46): the totals format renders anywhere,
        // a Windows bundle's Security log replays only through EvtQuery.
        match review::detect(path).with_context(|| format!("reading {}", path.display()))? {
            review::BundleKind::Totals => {
                let bundle =
                    review::read(path).with_context(|| format!("reading {}", path.display()))?;
                let source = format!(
                    "{} ({}) collected {}",
                    bundle.manifest.hostname, bundle.manifest.os, bundle.manifest.collected_at
                );
                let result = review::to_result(bundle);
                // A bundle is often reviewed on a box with no display — a
                // server over SSH. Print it there rather than failing at the
                // window.
                if args.no_ui {
                    review::print_report(&result, &source);
                    return Ok(());
                }
                return ui::run_review(result, source);
            }
            review::BundleKind::Windows(m) => {
                // One line, no context: the whole answer is which platform
                // can open it.
                #[cfg(not(windows))]
                return Err(refusal(
                    review::windows_bundle_refusal(path, &m),
                    args.no_ui,
                    stderr_is_terminal(),
                    show_notice,
                ));
                #[cfg(windows)]
                {
                    let source = windows_review_source(&m);
                    let result = import_for_review(path)
                        .with_context(|| format!("reading {}", path.display()))?;
                    if args.no_ui {
                        out!("{}", windows_review_text(&result, &source));
                        return Ok(());
                    }
                    return ui::run_review(result, source);
                }
            }
        }
    }

    // Updating is independent of the firewall backend, and on a headless
    // server the About box is unreachable — so it gets a CLI path on both
    // platforms rather than being GUI-only.
    if args.check_update || args.update {
        mark(&args.db_path, telemetry::Feature::Update);
        return run_update(args.update);
    }

    // On Linux, take the counter-backend path when one of the supported
    // firewall managers is actually in charge. Otherwise fall through to the
    // shared flow, which still serves --ui-preview and reports honestly that
    // the Windows evidence sources are unavailable here.
    #[cfg(target_os = "linux")]
    {
        if !elevation::is_elevated() {
            bail!(
                "firebreak must run as root on Linux — the firewall's rule files, its packet \
                 counters and /proc process attribution are all root-only. Re-run with sudo, \
                 or use --ui-preview to look at the interface unprivileged.\nTo start it from \
                 the desktop instead, run `sudo firebreak --install-desktop` once."
            );
        }
        // Writes under /usr, so it belongs after the root check and before
        // anything that needs a firewall backend — installing a launcher is
        // useful on a host Firebreak cannot yet audit.
        if args.install_desktop {
            mark(&args.db_path, telemetry::Feature::Desktop);
            outln!("{}", desktop::install()?);
            return Ok(());
        }
        if args.uninstall_desktop {
            outln!("{}", desktop::uninstall()?);
            return Ok(());
        }
        if let Some(backend) = linux::detect()? {
            return run_linux(&args, backend);
        }
        // The fall-through below is the Windows flow. For a command that
        // describes this host, reporting from it would answer about a
        // backend that is not here.
        if args.status || args.rules || args.no_ui {
            bail!(
                "no supported firewall backend (ufw, firewalld or nftables) is active on this host"
            );
        }
        errln!(
            "No supported Linux firewall backend is active (Firebreak supports ufw, \
             firewalld and raw nftables)."
        );
    }

    run_windows(args)
}

/// Check for a newer release and, when asked, install it. The signature gate
/// lives in `update`, so an unverifiable download is refused here too.
fn run_update(install: bool) -> Result<()> {
    let release = update::check()?;
    run_update_with(&release, install, &update::download_and_install)
}

/// [`run_update`] once the release is known, installing through `download`
/// — split out so tests can drive it without the network.
fn run_update_with(
    release: &update::Release,
    install: bool,
    download: &dyn Fn() -> Result<update::Installed>,
) -> Result<()> {
    outln!("Running: {}", release.current);
    outln!("Latest:  {}", release.latest);
    if !release.newer {
        outln!("Already up to date.");
        return Ok(());
    }
    // A package-managed binary still checks, but the update goes through the
    // package manager: replacing a file it owns desyncs its database (#45).
    #[cfg(target_os = "linux")]
    if let Some(m) = update::package_manager() {
        outln!("A newer release is available.");
        if install {
            bail!("{}", m.instruction(&release.latest));
        }
        outln!("{}", m.instruction(&release.latest));
        return Ok(());
    }
    if !install {
        outln!("A newer release is available. Run --update to install it.");
        return Ok(());
    }
    outln!("Downloading and verifying {}…", update::ASSET);
    let done = download()?;
    outln!(
        "Installed {} at {}. The previous binary is alongside it as {}.old.",
        release.latest,
        done.exe.display(),
        update::ASSET
    );
    #[cfg(target_os = "linux")]
    if done.desktop_refreshed {
        outln!(
            "The desktop entry now points at the new binary ({}).",
            desktop::DESKTOP_FILE
        );
    }
    Ok(())
}

/// `--telemetry <on|off|status|preview>`.
///
/// `preview` goes through the same builder the sender uses, so what it
/// prints and what would actually be posted cannot drift apart. That is the
/// whole point of it existing: nobody should have to read this source, or
/// take its word, to find out what a tool running as root sends home.
fn run_telemetry(cmd: &str, db_path: &std::path::Path, backend: &str) -> Result<()> {
    let store = Store::open(db_path)?;
    match cmd {
        "on" => {
            telemetry::set_consent(&store, telemetry::Consent::Granted, chrono::Utc::now())?;
            outln!("Telemetry is on — one anonymous ping a day, at most.");
            if !telemetry::configured() {
                outln!("This build has no collector configured, so nothing will actually be sent.");
            }
            outln!("See exactly what it sends:  firebreak --telemetry preview");
        }
        "off" => {
            telemetry::set_consent(&store, telemetry::Consent::Denied, chrono::Utc::now())?;
            outln!(
                "Telemetry is off. The stored install ID and run history have been erased, \
                 so there is nothing left here to send."
            );
        }
        "status" => {
            for line in telemetry::status_lines(&store) {
                outln!("{line}");
            }
        }
        "preview" => {
            outln!(
                "This is the entire payload, built by the same code that sends it.\n\
                 It goes to {} and nowhere else.\n",
                if telemetry::configured() {
                    telemetry::ENDPOINT
                } else {
                    "(no collector configured in this build)"
                }
            );
            console::out_raw(&format!(
                "{}\n",
                serde_json::to_string_pretty(&telemetry::preview(&store, backend)?)?
            ));
        }
        other => bail!("--telemetry takes on, off, status or preview (got {other:?})"),
    }
    Ok(())
}

/// Which feature this run's flags represent, if any. A run has one dominant
/// mode, so this is an ordered match rather than a set — the plain windowed
/// run, which is the common case, is deliberately not a "feature".
fn feature_for(args: &Args) -> Option<telemetry::Feature> {
    if args.collect.is_some() {
        Some(telemetry::Feature::Collect)
    } else if args.enable_only {
        Some(telemetry::Feature::EnableOnly)
    } else if args.export_support {
        Some(telemetry::Feature::Support)
    } else if args.no_ui {
        Some(telemetry::Feature::Headless)
    } else {
        None
    }
}

/// Count this run and post a ping if one is due, returning the in-flight
/// request. Bind the result to a named local for the rest of the run — it
/// waits on drop, so every early return gets a bounded chance to finish.
///
/// A store that will not open costs the ping, never the run.
fn start_ping(args: &Args, backend: &str) -> Option<telemetry::Ping> {
    let store = Store::open(&args.db_path).ok()?;
    if let Some(f) = feature_for(args) {
        telemetry::mark(&store, f);
    }
    telemetry::maybe_send(&store, backend, args.no_telemetry)
}

/// Note a feature as used, best effort.
///
/// Telemetry must never be able to fail a run, so a store that will not open
/// is simply not recorded. The `configured` check keeps a build with no
/// collector from opening the database at all.
fn mark(db_path: &std::path::Path, feature: telemetry::Feature) {
    if !telemetry::configured() {
        return;
    }
    if let Ok(store) = Store::open(db_path) {
        telemetry::mark(&store, feature);
    }
}

/// The Linux run. Deliberately not the Windows flow with substitutions: on
/// ufw there is no audit policy to enable, no event log to checkpoint and no
/// collection clock to start, because the kernel is already counting, so the
/// first run has a real answer. firewalld does need instrumenting, and there
/// the existing collection flags carry over exactly:
///
/// * `--enable-only` installs the shadow counter table and exits, i.e. starts
///   the clock — the same job it does on Windows.
/// * `--restore-audit` removes it again, leaving collected totals intact.
#[cfg(target_os = "linux")]
fn run_linux(args: &Args, backend: linux::Backend) -> Result<()> {
    // Declare the host's scope vocabulary before anything renders a rule.
    model::set_vocabulary(backend.scope_vocabulary());

    if let Some(cmd) = &args.telemetry {
        return run_telemetry(cmd, &args.db_path, backend.label());
    }
    let _ping = start_ping(args, backend.label());

    // Windows-only options must say so. Falling through to the window
    // instead would silently do something the user did not ask for.
    // --collect is supported on both platforms now, but they ship different
    // things: Windows hands over a Security log for the reviewer to replay,
    // Linux hands over the totals it has banked, because a kernel counter is
    // a gauge and there is no event stream to give.
    if let Some(path) = &args.collect {
        let out = path.clone().unwrap_or_else(|| {
            std::path::PathBuf::from(review::default_name(&pipeline::hostname()))
        });
        let written = review::export(&args.db_path, &out)?;
        outln!("Audit bundle written to:\n  {}", written.display());
        outln!(
            "Open it anywhere — Linux or Windows:  firebreak --review {}",
            written.display()
        );
        return Ok(());
    }

    for (requested, flag, why) in [
        (
            args.dump_filters,
            "--dump-filters",
            "there is no WFP filter table on Linux",
        ),
        (
            args.export_support,
            "--export-support",
            "the support bundle collects Windows audit state",
        ),
    ] {
        if requested {
            bail!("{flag} is not available on Linux — {why}");
        }
    }

    if args.enable_only {
        let message = linux::enable_collection(backend, &args.db_path)?;
        outln!("{message}");
        return Ok(());
    }
    if args.restore_audit {
        outln!("{}", linux::stop_collection(backend, &args.db_path)?);
        return Ok(());
    }

    if args.status {
        let status = linux_status(backend, linux::collection_active(backend), &args.db_path);
        return finish_status(&status, args.json);
    }
    if args.rules {
        let result = linux::bridge::analyze(&args.db_path, &progress)?;
        return print_rules(&result, args);
    }
    let store = Store::open(&args.db_path)?;
    if args.reset {
        store.reset_counter_state()?;
        outln!("Cleared collected rule usage. Counting restarts from the next run.");
        return Ok(());
    }
    if args.no_ui && args.json {
        drop(store);
        let result = linux::bridge::analyze(&args.db_path, &progress)?;
        let collecting = linux::collection_active(backend);
        print_json(&cli::report_json(&result, collecting))?;
        if !collecting {
            std::process::exit(cli::EXIT_NOT_COLLECTING);
        }
        return Ok(());
    }
    if args.no_ui {
        let prior = store.load_counter_state()?;
        let (report, next) = linux::analyze(backend, &prior)?;
        linux::bank_pass(&store, backend, &next)?;
        print_linux_report(backend, &report);
        if !linux::collection_active(backend) {
            std::process::exit(cli::EXIT_NOT_COLLECTING);
        }
        return Ok(());
    }

    // Default, as on Windows: boot straight to the window. The rule table,
    // filters, drawer and CSV export are the same ones — only the evidence
    // behind them differs.
    drop(store);
    ui::run_live(args.db_path.clone())
}

fn run_windows(args: Args) -> Result<()> {
    model::set_vocabulary(model::ScopeVocabulary::windows_profiles());

    // run() hands an unelevated Windows run to an elevated copy before it
    // gets here; this is the second guard behind it, and refuses.
    if !elevation::is_elevated() {
        bail!(
            "firebreak must run elevated (audit policy, Security log and WFP access all \
             require it). The elevation prompt was declined or unavailable."
        );
    }

    if let Some(cmd) = &args.telemetry {
        return run_telemetry(cmd, &args.db_path, "wfp");
    }
    // On a Linux host with no supported backend this flow still runs, and
    // calling that "wfp" would be a lie in the data.
    let _ping = start_ping(&args, if cfg!(windows) { "wfp" } else { "none" });

    if args.status {
        let status = windows_status(&args.db_path);
        return finish_status(&status, args.json);
    }
    if args.rules {
        let result = pipeline::analyze(&args.db_path, &progress)?;
        return print_rules(&result, &args);
    }
    if args.dump_filters {
        return dump_filters();
    }
    if args.export_support {
        let path = support::default_path();
        support::export(&path)?;
        outln!("Support bundle written to:\n  {}", path.display());
        outln!("Review/redact if needed, then send it back for diagnosis.");
        return Ok(());
    }
    if let Some(path) = args.collect {
        let out = path.unwrap_or_else(collect::default_bundle_path);
        collect::collect(&out, &|s: &str| outln!("{s}"))?;
        outln!("Bundle written to:\n  {}", out.display());
        outln!(
            "Open it with Firebreak on Windows:  firebreak --review {} \
             (or Settings -> Import Firebreak export...)",
            out.display()
        );
        return Ok(());
    }
    if args.restore_audit {
        let store = Store::open(&args.db_path)?;
        return restore_audit(&store);
    }
    if args.reset {
        pipeline::reset(&args.db_path)?;
        outln!("Cleared usage data and checkpoint. The next run re-scans the whole Security log.");
        return Ok(());
    }
    if args.enable_only {
        pipeline::enable_collection(&args.db_path, &|s: &str| outln!("{s}"))?;
        outln!(
            "--enable-only: auditing is enabled. Run firebreak again later to analyze.\n\
             Note: local audit policy can be overridden by Group Policy on refresh; \
             re-check with: auditpol /get /subcategory:{}",
            audit_control::FILTERING_PLATFORM_CONNECTION_GUID
        );
        return Ok(());
    }
    if args.no_ui {
        // A report never changes the host (#31). It used to switch auditing
        // on when it found it off, which on a busy server starts a
        // high-volume Security-log stream as a side effect of "print me a
        // report". Enabling is --enable-only's job, done on purpose.
        let out = windows_report(&LiveReportSource(&args.db_path), args.json)?;
        err!("{}", out.stderr);
        use std::io::IsTerminal;
        console::out_raw(&out.stdout_for(cfg!(windows), std::io::stdout().is_terminal()));
        if out.exit_code != 0 {
            std::process::exit(out.exit_code);
        }
        return Ok(());
    }

    // default: boot straight to the window; audit detection / enablement /
    // analysis run on background workers inside the app
    ui::run_live(args.db_path)
}

/// Progress for a CLI run, kept off stdout so stdout carries only the answer.
/// Each line carries the time since start, so one run is its own phase
/// profile (#43).
fn progress(s: &str) {
    errln!("{}", progress_line(progress_clock().elapsed(), s));
}

/// When the process started, as far as progress timing is concerned.
fn progress_clock() -> std::time::Instant {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *START.get_or_init(std::time::Instant::now)
}

/// `[  3.2s] Loading…` — ASCII, fixed width so the phases line up.
fn progress_line(elapsed: std::time::Duration, s: &str) -> String {
    format!("[{:>5.1}s] {s}", elapsed.as_secs_f64())
}

/// JSON goes out as UTF-8 and unfolded: it is for a parser, not a reader.
fn print_json(v: &serde_json::Value) -> Result<()> {
    console::out_raw(&format!("{}\n", serde_json::to_string_pretty(v)?));
    Ok(())
}

/// Print `status` and exit with its code: 0 only when definitely collecting.
fn finish_status(status: &cli::Status, json: bool) -> Result<()> {
    if json {
        print_json(&status.json())?;
    } else {
        out!("{}", status.text());
    }
    match status.exit_code() {
        0 => Ok(()),
        code => std::process::exit(code),
    }
}

fn print_rules(result: &pipeline::AnalysisResult, args: &Args) -> Result<()> {
    if args.json {
        print_json(&cli::rules_json(&result.rows, &args.rules_filter))
    } else {
        out!("{}", cli::rules_text(&result.rows, &args.rules_filter));
        Ok(())
    }
}

/// `status` on Windows. Every read is cheap: one audit-policy query and the
/// store's metadata. Nothing is ingested, so it answers in well under a
/// second even on a host with a large Security log.
fn windows_status(db_path: &std::path::Path) -> cli::Status {
    let store = Store::open(db_path).ok();
    let meta = |k: &str| store.as_ref().and_then(|s| s.get_meta(k).ok().flatten());
    cli::Status {
        version: env!("CARGO_PKG_VERSION"),
        platform: "windows",
        backend: "wfp".into(),
        collecting: pipeline::audit_enabled().ok(),
        collection_started: meta("collection_started"),
        last_ingest: meta("last_ingest"),
        db_path: db_path.display().to_string(),
        // `prior_audit_success` is recorded when Firebreak first enables
        // auditing and deleted by --restore-audit. `collection_stopped` is
        // written by the window's Stop and cleared by the next enable.
        // Together: "we turned it on, and nothing of ours turned it off".
        enabled_by_firebreak: enabled_by_firebreak(
            meta("prior_audit_success").is_some(),
            meta("collection_stopped").is_some(),
        ),
    }
}

/// `status` on Linux: whether the backend is counting now, read live by the
/// caller, and when collection started, from the store. Nothing is stored
/// about "collecting" itself — a stored flag goes stale after a reload or a
/// restore, and the live reading cannot (#74).
#[cfg(target_os = "linux")]
fn linux_status(
    backend: linux::Backend,
    collecting: bool,
    db_path: &std::path::Path,
) -> cli::Status {
    let store = Store::open(db_path).ok();
    let meta = |k: &str| store.as_ref().and_then(|s| s.get_meta(k).ok().flatten());
    cli::Status {
        version: env!("CARGO_PKG_VERSION"),
        platform: "linux",
        backend: backend.label().into(),
        collecting: Some(collecting),
        collection_started: meta("collection_started"),
        db_path: db_path.display().to_string(),
        ..Default::default()
    }
}

/// Whether collection is on because Firebreak turned it on and nothing of
/// Firebreak's has turned it off since. `status` uses it to tell "something
/// else switched auditing off" (Group Policy, most likely) from our own Stop.
fn enabled_by_firebreak(prior_recorded: bool, stopped_by_us: bool) -> bool {
    prior_recorded && !stopped_by_us
}

/// Everything the Windows report path may ask of the host. It has no way to
/// enable anything: a report reads, and enabling is `enable`'s job (#31).
trait ReportSource {
    fn audit_enabled(&self) -> Result<bool>;
    fn analyze(&self) -> Result<pipeline::AnalysisResult>;
}

struct LiveReportSource<'a>(&'a std::path::Path);

impl ReportSource for LiveReportSource<'_> {
    fn audit_enabled(&self) -> Result<bool> {
        pipeline::audit_enabled()
    }
    fn analyze(&self) -> Result<pipeline::AnalysisResult> {
        // Progress goes to stderr so stdout is only the report, which is
        // what a pipe or `--json` consumer wants.
        pipeline::analyze(self.0, &progress)
    }
}

/// What a report run prints, and the status it exits with.
struct ReportOutput {
    stdout: String,
    stderr: String,
    exit_code: i32,
    /// `stdout` is a JSON document, which goes out unfolded: folding a
    /// curly quote inside a string to `"` would break the document.
    json: bool,
}

impl ReportOutput {
    /// `stdout` as it should reach a stream with these properties.
    fn stdout_for(&self, windows: bool, terminal: bool) -> std::borrow::Cow<'_, str> {
        if self.json {
            std::borrow::Cow::Borrowed(&self.stdout)
        } else {
            console::for_stream(&self.stdout, windows, terminal)
        }
    }
}

/// The Windows report path, as a decision over its inputs: whatever the
/// audit state, report what exists. If auditing is off, say so on stderr,
/// name the command that enables it, and exit 3.
fn windows_report(src: &dyn ReportSource, json: bool) -> Result<ReportOutput> {
    let enabled = src.audit_enabled()?;
    let result = src.analyze()?;
    let stdout = if json {
        format!(
            "{}\n",
            serde_json::to_string_pretty(&cli::report_json(&result, enabled))?
        )
    } else {
        format!(
            "Ingested {} events ({} unattributed to a rule).\n{}",
            result.ctx.events_processed,
            result.ctx.unmatched_events,
            wfp_report_text(&result)
        )
    };
    Ok(ReportOutput {
        stdout,
        stderr: audit_off_notice(enabled)
            .map(|n| format!("{n}\n"))
            .unwrap_or_default(),
        exit_code: if enabled { 0 } else { cli::EXIT_NOT_COLLECTING },
        json,
    })
}

/// What `--no-ui` says before reporting when connection auditing is off.
/// It names the command that turns auditing on and does not run it (#31).
fn audit_off_notice(audit_enabled: bool) -> Option<String> {
    (!audit_enabled).then(|| {
        "Connection auditing is OFF, so no new events are being recorded. The report \
         below covers only what was collected before.\nTo start collecting: \
         firebreak --enable-only   (undo later with --restore-audit)"
            .to_string()
    })
}

/// Put the host's audit configuration back to what was recorded before
/// firebreak first changed it (S-06). Collected usage data is left untouched.
fn restore_audit(store: &Store) -> Result<()> {
    outln!("{}", pipeline::restore_audit_state(store)?);
    Ok(())
}

fn dump_filters() -> Result<()> {
    let filters = filter_map::enumerate_filters()?;
    outln!("filter_id\tname\tprovider_context_key\tprovider_data_utf16\tprovider_data_hex");
    for f in &filters {
        outln!(
            "{}\t{}\t{}\t{}\t{}",
            f.filter_id,
            f.name,
            f.provider_context_key,
            printable_or_blank(&f.provider_data_utf16),
            f.provider_data_hex
        );
    }
    errln!(
        "{} filters. Cross-check a FilterRTID from a 5156 event against this list.",
        filters.len()
    );
    Ok(())
}

/// The dump's utf16 column, shown only when it reads as text (#30). Most
/// filters carry binary provider data, and reinterpreting those bytes as
/// UTF-16 yields plausible-looking letters (`04 02` is `Ȅ`), so "no control
/// characters" is not enough. The test is printable ASCII, which is what a
/// rule-id string is. Anything else is blanked here and still shown, losslessly,
/// in the hex column. Display only: `filter_map` matches on the real field.
fn printable_or_blank(s: &str) -> &str {
    if s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        s
    } else {
        ""
    }
}

/// Text report for a counter-based backend. Unused, used and unmeasurable
/// are three separate sections on purpose: folding "we could not read this
/// rule's counter" into the zero-hit list would invite the user to delete a
/// rule Firebreak never actually observed.
#[cfg(target_os = "linux")]
fn print_linux_report(backend: linux::Backend, report: &linux::Report) {
    // The one line of the headless path no test executes: reading the host's
    // own files is exactly the host-dependence the `Sources` seam exists to
    // keep out of the tests. `the_system_sources_are_ufws_two_defaults_files`
    // pins what `system()` returns; everything below it is covered by
    // `linux_report_text`'s tests.
    out!(
        "{}",
        linux_report_text(backend, report, &linux::default_policy::Sources::system())
    );
}

/// As [`print_linux_report`], rendered to a string and reading the stance
/// from the supplied sources so the whole report can be asserted on without
/// depending on the host it runs on.
#[cfg(target_os = "linux")]
fn linux_report_text(
    backend: linux::Backend,
    report: &linux::Report,
    sources: &linux::default_policy::Sources,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Backend: {} — {}",
        backend.label(),
        backend.evidence_summary()
    );
    if backend.needs_instrumentation() {
        let _ = writeln!(
            out,
            "Collection: opt-in (--enable-only), removable (--restore-audit)"
        );
    }
    // The rules below are exceptions; this is the verdict in the gaps
    // between them, and without it a reader cannot tell whether a port with
    // no rule is closed or wide open.
    match linux::default_policy::read_from(backend, sources) {
        Some(d) => {
            let _ = writeln!(
                out,
                "Unmatched inbound: {} — {}",
                d.verdict.headline().to_lowercase(),
                d.detail
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Unmatched inbound: could not be determined on this host"
            );
        }
    }

    let unused = report.unused();
    // A never-matched rule that still has something listening behind it is a
    // different conversation from one with nothing there: the first may just
    // be waiting for its first connection.
    let (idle, rest): (Vec<&&linux::RuleUsageRow>, Vec<&&linux::RuleUsageRow>) =
        unused.iter().partition(|r| !r.listening.is_empty());
    // "Nothing listening" is only a finding for a rule with a port to check;
    // for `iif lo` or an ICMP type it would be a claim about nothing (#73).
    let (empty, unchecked): (Vec<&&linux::RuleUsageRow>, Vec<_>) = rest
        .into_iter()
        .partition(|r| listeners::listener_scoped(&r.rule));
    let _ = writeln!(
        out,
        "\n=== Never matched, nothing listening ({}) — strongest disable candidates ===",
        empty.len()
    );
    for row in &empty {
        let _ = writeln!(
            out,
            "  {}  [{} {}]",
            row.rule.display_name, row.rule.direction, row.rule.action
        );
    }

    if !unchecked.is_empty() {
        let _ = writeln!(
            out,
            "\n=== Never matched, listener not checked ({}) ===",
            unchecked.len()
        );
        let _ = writeln!(out, "{}", review::LISTENER_NOT_CHECKED);
        for row in &unchecked {
            let _ = writeln!(
                out,
                "  {}  [{} {}]",
                row.rule.display_name, row.rule.direction, row.rule.action
            );
        }
    }

    if !idle.is_empty() {
        let _ = writeln!(
            out,
            "\n=== Never matched, but something is listening ({}) ===",
            idle.len()
        );
        let _ = writeln!(
            out,
            "(the port is open and a process is behind it — it may simply be idle)"
        );
        for row in &idle {
            let _ = writeln!(
                out,
                "  {}  <- {}",
                row.rule.display_name,
                row.listening.join(", ")
            );
        }
    }

    let mut used: Vec<_> = report
        .rows
        .iter()
        .filter(|r| r.hits.unwrap_or(0) > 0)
        .collect();
    used.sort_by_key(|r| std::cmp::Reverse(r.hits.unwrap_or(0)));
    let _ = writeln!(out, "\n=== Matched (most first) ===");
    for row in used {
        let behind = if row.listening.is_empty() {
            String::new()
        } else {
            format!("  <- {}", row.listening.join(", "))
        };
        let _ = writeln!(
            out,
            "  {:>12} packets  {}{behind}",
            row.hits.unwrap_or(0),
            row.rule.display_name
        );
    }

    if let Some(note) = &report.note {
        let _ = writeln!(out, "\nNote: {note}");
    }

    if !report.unmeasurable.is_empty() {
        let _ = writeln!(
            out,
            "\n=== Not measurable ({}) — active, but with no usable hit count ===",
            report.unmeasurable.len()
        );
        let _ = writeln!(
            out,
            "(these are NOT unused; Firebreak simply cannot count them)"
        );
        for (id, why) in &report.unmeasurable {
            let _ = writeln!(out, "  {id}\n      {why}");
        }
    }

    out
}

/// Replay a Windows bundle's Security log into a throwaway store.
///
/// The store gets a fresh directory of its own: `Store::open` refuses a
/// parent not owned by Administrators/SYSTEM, which a bare `%TEMP%` usually
/// is not, and a directory created here is admin-only from the start.
#[cfg(windows)]
fn import_for_review(path: &std::path::Path) -> Result<pipeline::AnalysisResult> {
    model::set_vocabulary(model::ScopeVocabulary::windows_profiles());
    let dir = syspath::scratch_path("review", "d");
    let result = pipeline::import_bundle(&dir.join("review.db"), path, true, &progress);
    // The rows are built; nothing reads the store again.
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// A Windows bundle refused off Windows (#68). The message always goes to
/// stderr via the returned error, but launched from a desktop entry nobody
/// reads stderr, so it is also `show`n in a window there — unless the user
/// asked for no window, or a terminal is attached to read it on.
#[cfg(any(not(windows), test))]
fn refusal(msg: String, no_ui: bool, stderr_tty: bool, show: impl FnOnce(&str)) -> anyhow::Error {
    if !no_ui && !stderr_tty {
        show(&msg);
    }
    anyhow::anyhow!(msg)
}

#[cfg(all(not(windows), test))]
thread_local! {
    /// A test's stand-in for the terminal: what `stderr_is_terminal` answers.
    static TEST_STDERR_TTY: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    /// What `show_notice` was asked to show; a test runner cannot open a window.
    static TEST_NOTICES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Whether anyone can read stderr. Its own seam so a test can drive
/// `run_with`'s refusal wiring both ways.
#[cfg(not(windows))]
fn stderr_is_terminal() -> bool {
    #[cfg(test)]
    if let Some(tty) = TEST_STDERR_TTY.with(|t| t.get()) {
        return tty;
    }
    std::io::IsTerminal::is_terminal(&std::io::stderr())
}

/// The #68 notice window; recorded rather than opened under test.
#[cfg(not(windows))]
fn show_notice(msg: &str) {
    #[cfg(test)]
    TEST_NOTICES.with(|n| n.borrow_mut().push(msg.to_owned()));
    if !cfg!(test) {
        let _ = ui::run_notice(msg.to_owned());
    }
}

/// The source-host band for a Windows bundle, from its own manifest.
#[cfg(any(windows, test))]
fn windows_review_source(m: &collect::Manifest) -> String {
    format!("{} ({}) collected {}", m.hostname, m.os, m.collected_at)
}

/// `review --no-ui` for a Windows bundle: the same header the totals report
/// opens with, so a review is never mistaken for this host's own report,
/// then the Windows report over the replayed events.
#[cfg(any(windows, test))]
fn windows_review_text(result: &pipeline::AnalysisResult, source: &str) -> String {
    let mut out = format!(
        "Reviewing: {source}\nRead-only — this describes another machine's firewall.\n\n\
         Ingested {} events ({} unattributed).\n",
        result.ctx.events_processed, result.ctx.unmatched_events
    );
    if !result.ctx.note.is_empty() {
        out.push_str(&format!("Note: {}\n", result.ctx.note));
    }
    out.push('\n');
    out.push_str(&wfp_report_text(result));
    out
}

/// The Windows text report, rendered to a string so the whole report is
/// assertable from any host — the Windows `--no-ui` path cannot be executed
/// on the machine this is built on.
///
/// Every rule section reads a row set with the synthetic catch-all row
/// filtered out. It is not a rule: `default_policy::row` sets
/// `enabled: "True"` with no usage, so it satisfied "enabled and never
/// matched" and the report invited the reader to disable the host's default
/// inbound stance (#21). The verdict itself is not lost — it is stated on its
/// own line, the way the Linux report states it.
fn wfp_report_text(result: &pipeline::AnalysisResult) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    // The rules below are exceptions; this is the verdict in the gaps
    // between them, and without it a reader cannot tell whether a listening
    // socket with no rule is closed or wide open.
    match &result.ctx.default_inbound {
        Some(d) => {
            let _ = writeln!(
                out,
                "Unmatched inbound: {} — {}",
                d.headline.to_lowercase(),
                d.detail
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Unmatched inbound: could not be determined on this host"
            );
        }
    }

    // The boundary for every rule section here, present and future: rows a
    // reader can actually act on.
    let rules: Vec<&ui::RuleRow> = result
        .rows
        .iter()
        .filter(|r| !r.is_default_policy())
        .collect();
    let mut sorted = rules.clone();
    sorted.sort_by_key(|r| r.total_hits());

    let _ = writeln!(out, "\n=== Zero-hit enabled rules (disable candidates) ===");
    // `is_zero_hit` is the GUI's own predicate for this list: measured, never
    // matched, and something Firebreak can switch off. A rule nobody counted
    // is unknown rather than zero, and a WFP filter is not a rule.
    for r in sorted
        .iter()
        .filter(|r| r.is_zero_hit() && r.rule.is_enabled())
    {
        let _ = writeln!(
            out,
            "  {} [{}] {} {} — scope: {}",
            r.rule.display_name,
            r.rule.direction,
            r.rule.action,
            r.rule.profile,
            listeners::scope_summary(&r.rule)
        );
    }

    let _ = writeln!(out, "\n=== Used rules (most hits first) ===");
    for r in sorted.iter().rev() {
        if let Some(u) = r
            .usage
            .as_ref()
            .filter(|u| u.allow_count + u.block_count > 0)
        {
            let _ = writeln!(
                out,
                "  {:>8} allow / {:>6} block  {}  last {}  apps: {}{}",
                u.allow_count,
                u.block_count,
                r.rule.display_name,
                u.last_seen.as_deref().unwrap_or("-"),
                r.seen_apps.join(", "),
                if r.listening.is_empty() {
                    String::new()
                } else {
                    format!("  listening: {}", r.listening.join(", "))
                }
            );
        }
    }

    let _ = writeln!(out, "\n=== Baseline flags ===");
    for r in rules
        .iter()
        .filter(|r| !r.flags.is_empty() && r.rule.is_enabled())
    {
        for f in &r.flags {
            let _ = writeln!(
                out,
                "  [{}] {} — {}",
                f.title, r.rule.display_name, f.advice
            );
        }
    }

    if !result.unmatched.is_empty() {
        let _ = writeln!(out, "\n=== Unattributed events (top 20) ===");
        let _ = writeln!(
            out,
            "(traffic decided by a default/system WFP filter, not a firewall rule — \
             e.g. the default block policy)"
        );
        for u in result.unmatched.iter().take(20) {
            let _ = writeln!(
                out,
                "  {}: {} allow / {} block, apps: {}",
                u.filter_name,
                u.usage.allow_count,
                u.usage.block_count,
                u.usage
                    .apps
                    .iter()
                    .take(3)
                    .map(|(p, _)| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }

    if !result.listeners.is_empty() {
        let _ = writeln!(out, "\n=== Active listening sockets ===");
        let mut sorted: Vec<_> = result.listeners.iter().collect();
        sorted.sort_by_key(|l| (l.proto.clone(), l.local_port));
        for l in sorted {
            let _ = writeln!(
                out,
                "  {:<4} {:>21}  {} (pid {})",
                l.proto,
                format!("{}:{}", l.local_address, l.local_port),
                if l.process_name.is_empty() {
                    "?"
                } else {
                    &l.process_name
                },
                l.pid
            );
        }
    }

    out
}

#[cfg(test)]
mod help_status_tests;

#[cfg(test)]
mod tests {
    use super::{
        audit_off_notice, help, launch, parse_args_from, printable_or_blank, progress_line,
        version_line, Launch,
    };

    /// The stderr profile the owner reads before/after timings from.
    #[test]
    fn progress_lines_carry_elapsed_time() {
        use std::time::Duration;
        assert_eq!(
            progress_line(Duration::from_millis(3240), "Loading"),
            "[  3.2s] Loading"
        );
        assert_eq!(
            progress_line(Duration::from_secs(61), "Building report"),
            "[ 61.0s] Building report"
        );
    }

    #[test]
    fn dump_blanks_binary_provider_data_but_keeps_text() {
        // Binary data reinterpreted as UTF-16, as seen on scUTL01. These
        // contain no control characters (decode_provider_data already strips
        // those), so "not a control character" would wrongly keep them.
        assert_eq!(printable_or_blank("\u{0204}"), "");
        assert_eq!(printable_or_blank("+ä"), "");
        assert_eq!(printable_or_blank("¦Ç"), "");
        // a rule-id string survives whole
        assert_eq!(
            printable_or_blank("{2C5D8F41-9B0A-4E77-A1C3-6F2B90D4E815}"),
            "{2C5D8F41-9B0A-4E77-A1C3-6F2B90D4E815}"
        );
        assert_eq!(printable_or_blank("CoreNet DHCP-In"), "CoreNet DHCP-In");
        assert_eq!(printable_or_blank(""), "");
    }

    #[test]
    fn report_on_a_host_not_collecting_points_at_enable_and_does_not_enable() {
        let n = audit_off_notice(false).expect("auditing off must be said, not fixed silently");
        assert!(
            n.contains("--enable-only"),
            "names the command that enables: {n}"
        );
        assert!(
            n.contains("--restore-audit"),
            "and the one that undoes it: {n}"
        );
        assert_eq!(
            audit_off_notice(true),
            None,
            "nothing to say when collecting"
        );
    }

    fn parse(argv: &[&str]) -> super::Args {
        parse_args_from(argv.iter().map(|s| (*s).to_string()))
    }

    /// As `parse`, but returns the combination check instead of exiting, so
    /// a refusal is assertable.
    fn check(argv: &[&str]) -> Result<(), String> {
        let mut args = parse(&[]);
        for a in argv {
            match *a {
                "status" => args.status = true,
                "rules" => args.rules = true,
                "report" => args.no_ui = true,
                "--json" => args.json = true,
                "--unused" => args.rules_filter.unused = true,
                "review" => {
                    args.no_ui = true;
                    args.review = Some("b.zip".into());
                }
                other => panic!("check() does not model {other}"),
            }
        }
        super::check_combination(&args)
    }

    #[test]
    fn commands_are_names_for_the_existing_flags() {
        assert!(parse(&["enable"]).enable_only);
        assert!(parse(&["restore"]).restore_audit);
        assert!(parse(&["report"]).no_ui);
        assert_eq!(
            parse(&["collect", "out.zip"]).collect,
            Some(Some("out.zip".into()))
        );
        let r = parse(&["review", "b.zip"]);
        assert_eq!(r.review, Some("b.zip".into()));
        assert!(r.no_ui, "the command form of review prints");
        assert!(
            !parse(&["--review", "b.zip"]).no_ui,
            "the flag form still opens a window"
        );
    }

    #[test]
    fn rules_takes_filters_before_or_after_it() {
        let a = parse(&["rules", "--unused", "--direction", "in", "--json"]);
        assert!(a.rules && a.json && a.rules_filter.unused);
        assert_eq!(a.rules_filter.direction, Some(crate::cli::Direction::In));
        let b = parse(&["--enabled", "rules"]);
        assert!(b.rules && b.rules_filter.enabled);
    }

    struct FakeSource {
        enabled: bool,
    }

    impl super::ReportSource for FakeSource {
        fn audit_enabled(&self) -> anyhow::Result<bool> {
            Ok(self.enabled)
        }
        fn analyze(&self) -> anyhow::Result<crate::pipeline::AnalysisResult> {
            Ok(crate::pipeline::AnalysisResult {
                rows: Vec::new(),
                ctx: Default::default(),
                unmatched: Vec::new(),
                listeners: Vec::new(),
            })
        }
    }

    /// #31: with auditing off, the report still reports, says so on stderr,
    /// and exits 3. It cannot enable anything: `ReportSource` has no way to.
    #[test]
    fn a_report_on_a_host_not_collecting_reports_warns_and_exits_3() {
        let off = super::windows_report(&FakeSource { enabled: false }, false).unwrap();
        assert_eq!(off.exit_code, crate::cli::EXIT_NOT_COLLECTING);
        assert!(off.stderr.contains("--enable-only"), "{}", off.stderr);
        assert!(
            off.stdout.starts_with("Ingested 0 events"),
            "{}",
            off.stdout
        );

        let on = super::windows_report(&FakeSource { enabled: true }, false).unwrap();
        assert_eq!(on.exit_code, 0);
        assert_eq!(on.stderr, "");
    }

    #[test]
    fn report_json_stdout_is_one_json_document_even_when_not_collecting() {
        let off = super::windows_report(&FakeSource { enabled: false }, true).unwrap();
        let v: serde_json::Value = serde_json::from_str(&off.stdout).expect("stdout is JSON");
        assert_eq!(v["collecting"], false);
        assert_eq!(off.exit_code, crate::cli::EXIT_NOT_COLLECTING);
    }

    /// A source whose text carries glyphs the Windows pipe fold rewrites.
    struct QuotedSource;

    impl super::ReportSource for QuotedSource {
        fn audit_enabled(&self) -> anyhow::Result<bool> {
            Ok(true)
        }
        fn analyze(&self) -> anyhow::Result<crate::pipeline::AnalysisResult> {
            let mut r = super::ReportSource::analyze(&FakeSource { enabled: true })?;
            r.ctx.hostname = "Allow \u{201c}Remote Desktop\u{201d} \u{2014} TCP".into();
            Ok(r)
        }
    }

    /// #47: on a Windows pipe the text report folds to ASCII, but `--json`
    /// goes out as it is. Folding `“` to `"` inside a JSON string ends the
    /// string early and the document no longer parses.
    #[test]
    fn a_piped_windows_json_report_is_not_folded() {
        let json = super::windows_report(&QuotedSource, true).unwrap();
        let piped = json.stdout_for(true, false);
        let v: serde_json::Value = serde_json::from_str(&piped).expect("piped stdout is JSON");
        assert_eq!(
            v["host"],
            "Allow \u{201c}Remote Desktop\u{201d} \u{2014} TCP"
        );

        let text = super::windows_report(&QuotedSource, false).unwrap();
        assert!(text.stdout_for(true, false).is_ascii(), "text report folds");
        assert_eq!(text.stdout_for(true, true), text.stdout, "console as is");
    }

    #[test]
    fn our_own_stop_is_not_blamed_on_group_policy() {
        assert!(super::enabled_by_firebreak(true, false), "ours, still on");
        assert!(
            !super::enabled_by_firebreak(true, true),
            "ours, stopped by us"
        );
        assert!(!super::enabled_by_firebreak(false, false), "never ours");
    }

    #[test]
    fn the_report_word_is_as_strict_as_status_and_rules() {
        let mut a = parse(&["report"]);
        a.enable_only = true;
        assert!(super::check_combination(&a).is_err(), "report enable");
        let mut b = parse(&["report"]);
        b.reset = true;
        assert!(super::check_combination(&b).is_err(), "report --reset");
        assert!(super::check_combination(&parse(&["report"])).is_ok());
    }

    #[test]
    fn read_only_commands_refuse_a_mode_that_changes_the_host() {
        let mut a = parse(&["status", "--json"]);
        a.enable_only = true;
        assert!(
            super::check_combination(&a).is_err(),
            "status --json enable"
        );
        let mut b = parse(&["rules"]);
        b.collect = Some(None);
        assert!(super::check_combination(&b).is_err(), "rules collect");
        let mut c = parse(&["report", "--json"]);
        c.reset = true;
        assert!(
            super::check_combination(&c).is_err(),
            "report --json --reset"
        );
        // the old flags keep their old tolerance
        let mut d = parse(&["--no-ui"]);
        d.enable_only = true;
        assert!(
            super::check_combination(&d).is_ok(),
            "--enable-only --no-ui"
        );
    }

    #[test]
    fn options_that_need_a_command_are_refused_without_it() {
        assert!(
            check(&["--unused"]).is_err(),
            "a filter with nothing to filter"
        );
        assert!(check(&["--json"]).is_err(), "json on the window");
        assert!(
            check(&["review", "--json"]).is_err(),
            "review has no json form"
        );
        assert!(
            check(&["status", "rules"]).is_err(),
            "one command at a time"
        );
        assert!(check(&["status", "--json"]).is_ok());
        assert!(check(&["rules", "--unused", "--json"]).is_ok());
        assert!(check(&["report", "--json"]).is_ok());
    }

    #[test]
    fn collect_without_path_defaults() {
        let a = parse(&["--collect"]);
        assert_eq!(a.collect, Some(None));
    }

    #[test]
    fn collect_with_path_takes_it() {
        let a = parse(&["--collect", r"C:\out.zip"]);
        assert_eq!(a.collect, Some(Some(r"C:\out.zip".into())));
    }

    #[test]
    fn collect_does_not_swallow_following_flag() {
        // regression for F2: `--collect --enable-only` must run both, not
        // silently drop --enable-only while peeking for a path
        let a = parse(&["--collect", "--enable-only"]);
        assert_eq!(a.collect, Some(None));
        assert!(a.enable_only);
    }

    #[test]
    fn db_takes_a_path() {
        let a = parse(&["--db", r"D:\fb.db"]);
        assert_eq!(a.db_path, std::path::PathBuf::from(r"D:\fb.db"));
    }

    /// The headless report, rendered as text instead of printed (#19).
    ///
    /// `--no-ui` read the host's default inbound stance from inside the
    /// printing function, where nothing executed it: deleting that read left
    /// the gate green while every headless report silently dropped the
    /// verdict that says whether a listening socket with no rule is exposed.
    /// It is the second site of the defect PR #18 closed in `linux::bridge`.
    ///
    /// These assert on the **whole** rendered report rather than a stance
    /// line alone, because a helper that only produces the line could still
    /// be dropped from the report with nothing failing — which is the actual
    /// defect.
    #[cfg(target_os = "linux")]
    mod linux_report {
        use crate::linux::{default_policy::Sources, Backend, Report, RuleUsageRow};

        /// A ufw defaults file at a path nothing else in the run touches.
        /// The seam exists precisely so no test reads the host's real one —
        /// a report whose content depends on the host it runs on is the bug
        /// this line of work is fixing.
        fn ufw_sources(tag: &str, body: &str) -> (std::path::PathBuf, Sources) {
            let dir = std::env::temp_dir().join(format!("fb-noui-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("ufw.conf");
            std::fs::write(&file, body).unwrap();
            (
                dir,
                Sources {
                    ufw_defaults: vec![file],
                },
            )
        }

        fn row(name: &str, action: &str, hits: Option<i64>) -> RuleUsageRow {
            RuleUsageRow {
                listening: Vec::new(),
                hits,
                rule: crate::model::RuleInfo {
                    name: name.into(),
                    display_name: name.into(),
                    description: None,
                    enabled: "True".into(),
                    direction: "Inbound".into(),
                    action: action.into(),
                    profile: "Any".into(),
                    group: None,
                    program: None,
                    protocol: None,
                    local_port: None,
                    remote_port: None,
                    service: None,
                    remote_address: None,
                    policy_source: None,
                    policy_source_type: None,
                },
            }
        }

        fn one_rule_report() -> Report {
            Report {
                rows: vec![row("a", "Allow", Some(4))],
                note: None,
                unmeasurable: vec![],
            }
        }

        /// The stance comes from the sources handed in, and it lands in the
        /// report. Asserted as the exact text of the whole report so that
        /// neither the line nor its wording can go missing unnoticed.
        #[test]
        fn the_headless_report_reads_the_stance_through_the_supplied_sources() {
            let (dir, sources) = ufw_sources(
                "stance-drop",
                "# /etc/default/ufw\nIPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n\
                 DEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n",
            );

            let text = crate::linux_report_text(Backend::Ufw, &one_rule_report(), &sources);

            // The *output* policy in the same file is accept; reading the
            // wrong key would report this host as open.
            assert_eq!(
                text,
                concat!(
                    "Backend: ufw — iptables counters, always on — nothing to enable\n",
                    "Unmatched inbound: blocked — ufw's DEFAULT_INPUT_POLICY is DROP\n",
                    "\n=== Never matched, nothing listening (0) — strongest disable candidates ===\n",
                    "\n=== Matched (most first) ===\n",
                    "             4 packets  a\n",
                )
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// #73: sshd listened on port 22 and `tcp dport 22 accept` was still
        /// filed under "nothing listening", beside `iif lo accept`, which has
        /// no port for anything to listen on. A port rule with a listener is
        /// idle, not empty; a portless rule gets its own group.
        #[test]
        fn nothing_listening_holds_only_port_rules_with_no_listener() {
            let (dir, sources) = ufw_sources("listeners", "DEFAULT_INPUT_POLICY=\"DROP\"\n");
            let port_rule = |name: &str, port: &str| {
                let mut r = row(name, "Allow", Some(0));
                r.rule.protocol = Some("tcp".into());
                r.rule.local_port = Some(port.into());
                r
            };
            let mut ssh = port_rule("tcp dport 22 accept", "22");
            ssh.listening = vec!["sshd:22".into()];
            let report = Report {
                rows: vec![
                    ssh,
                    port_rule("tcp dport 8080 accept", "8080"),
                    row("iif \"lo\" accept", "Allow", Some(0)),
                ],
                note: None,
                unmeasurable: vec![],
            };

            let text = crate::linux_report_text(Backend::Ufw, &report, &sources);

            let start = text.find("\n=== Never matched").unwrap();
            let end = text.find("\n=== Matched").unwrap();
            assert_eq!(
                &text[start..end],
                concat!(
                    "\n=== Never matched, nothing listening (1) — strongest disable candidates ===\n",
                    "  tcp dport 8080 accept  [Inbound Allow]\n",
                    "\n=== Never matched, listener not checked (1) ===\n",
                    "(no port Firebreak can check — portless, a named set, or not TCP/UDP — so \
                     listener presence says nothing here)\n",
                    "  iif \"lo\" accept  [Inbound Allow]\n",
                    "\n=== Never matched, but something is listening (1) ===\n",
                    "(the port is open and a process is behind it — it may simply be idle)\n",
                    "  tcp dport 22 accept  <- sshd:22\n",
                )
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A defaults file that exists but names no input policy is
        /// unreadable, not a deny. Reporting a block that is not there tells
        /// someone an exposed port is shut — see CLAUDE.md, "The
        /// default-inbound row": never assumed, unreadable is unknown.
        #[test]
        fn an_unreadable_default_is_unknown_never_a_deny() {
            let (dir, sources) = ufw_sources(
                "stance-nokey",
                "IPV6=yes\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n",
            );

            let text = crate::linux_report_text(Backend::Ufw, &one_rule_report(), &sources);

            assert!(
                text.contains("Unmatched inbound: could not be determined on this host"),
                "{text}"
            );
            for verdict in ["blocked", "rejected", "allowed"] {
                assert!(
                    !text.contains(verdict),
                    "unknown must never render as {verdict}:\n{text}"
                );
            }

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The Windows headless report (#21).
    ///
    /// The synthetic catch-all row is enabled and has no usage, so it
    /// satisfied the old "enabled and never matched" filter and `--no-ui`
    /// listed the host's default inbound stance as a disable candidate — the
    /// one place CLAUDE.md's exclusion was never applied. Asserted as the
    /// exact text of the whole report, because a stance line produced by a
    /// helper nothing checks could be dropped again with nothing failing.
    mod wfp_report {
        use crate::{model::RuleInfo, pipeline::AnalysisResult, ui};

        fn rule(name: &str, source_type: Option<&str>) -> RuleInfo {
            RuleInfo {
                name: name.into(),
                display_name: name.into(),
                description: None,
                enabled: "True".into(),
                direction: "Inbound".into(),
                action: "Allow".into(),
                profile: "Any".into(),
                group: None,
                program: None,
                protocol: Some("TCP".into()),
                local_port: Some("22".into()),
                remote_port: None,
                service: None,
                remote_address: None,
                policy_source: None,
                policy_source_type: source_type.map(str::to_string),
            }
        }

        /// An enabled rule with no usage at all: measured (Windows ingests
        /// events, so "none" is an answer), never matched, editable.
        fn row(rule: RuleInfo) -> ui::RuleRow {
            ui::RuleRow {
                target_enabled: true,
                target_scopes: crate::model::ScopeSet::from_rule(
                    &rule,
                    &crate::model::vocabulary(),
                ),
                rule,
                usage: None,
                flags: Vec::new(),
                seen_apps: Vec::new(),
                listening: Vec::new(),
                reviewed: ui::ReviewState::No,
                hits_known: true,
            }
        }

        fn result(rows: Vec<ui::RuleRow>, stance: Option<ui::DefaultInbound>) -> AnalysisResult {
            AnalysisResult {
                rows,
                ctx: ui::AuditContext {
                    default_inbound: stance,
                    ..Default::default()
                },
                unmatched: Vec::new(),
                listeners: Vec::new(),
            }
        }

        /// Three zero-hit enabled rows reach the report; exactly one of them
        /// is a disable candidate. The synthetic verdict row cannot be
        /// disabled and is stated on its own line instead; the WFP filter is
        /// not a rule Firebreak can touch. The row that *is* a candidate
        /// still appears, so the filter has not simply emptied the list.
        #[test]
        fn the_default_policy_row_is_not_a_disable_candidate() {
            let synthetic = crate::default_policy::row(
                crate::default_policy::Verdict::Drop,
                "Domain,Private,Public",
                "Domain: DefaultInboundAction is Block",
                "everything else".into(),
            );
            let res = result(
                vec![
                    row(rule("ssh", None)),
                    row(rule("some-wfp-filter", Some(RuleInfo::SOURCE_TYPE_WFP))),
                    synthetic,
                ],
                Some(ui::DefaultInbound {
                    headline: "Blocked".into(),
                    socket_note: "no rule — unsolicited inbound blocked".into(),
                    source: "Windows Firewall profiles".into(),
                    detail: "Domain: DefaultInboundAction is Block".into(),
                }),
            );

            assert_eq!(
                crate::wfp_report_text(&res),
                concat!(
                    "Unmatched inbound: blocked — Domain: DefaultInboundAction is Block\n",
                    "\n=== Zero-hit enabled rules (disable candidates) ===\n",
                    "  ssh [Inbound] Allow Any — scope: TCP 22\n",
                    "\n=== Used rules (most hits first) ===\n",
                    "\n=== Baseline flags ===\n",
                )
            );
        }

        /// The boundary itself, not one section's use of it. The zero-hit
        /// section excludes the synthetic row on its own — `is_zero_hit`
        /// wants an editable rule with counted hits, and the verdict row is
        /// neither — so removing the `!is_default_policy()` filter changes
        /// nothing there and nothing catches it. Every other section reads the
        /// same set, and "Used rules" and "Baseline flags" gate on usage and
        /// flags rather than on what kind of row it is.
        ///
        /// So this gives the synthetic row both, which no real one has, and
        /// asserts it still appears nowhere: the verdict is stated on its own
        /// line and never as something the reader can act on. Dropping the
        /// filter turns this red.
        #[test]
        fn the_default_policy_row_reaches_no_section_however_it_is_furnished() {
            let mut synthetic = crate::default_policy::row(
                crate::default_policy::Verdict::Drop,
                "Domain,Private,Public",
                "Domain: DefaultInboundAction is Block",
                "everything else".into(),
            );
            synthetic.usage = Some(crate::model::RuleUsage {
                allow_count: 7,
                block_count: 11,
                last_seen: Some("2026-09-20".into()),
                ..Default::default()
            });
            synthetic.flags = vec![crate::model::BaselineFlag {
                title: "wide open",
                advice: "narrow it",
            }];
            synthetic.hits_known = true;

            let text = crate::wfp_report_text(&result(
                vec![row(rule("ssh", None)), synthetic],
                Some(ui::DefaultInbound {
                    headline: "Blocked".into(),
                    socket_note: "no rule — unsolicited inbound blocked".into(),
                    source: "Windows Firewall profiles".into(),
                    detail: "Domain: DefaultInboundAction is Block".into(),
                }),
            ));

            assert!(
                !text.contains("(default) everything else"),
                "the synthetic verdict row is not a rule and must reach no rule section, \
                 however it happens to be furnished — it is stated on its own line instead:\n{text}"
            );
            assert!(
                text.starts_with("Unmatched inbound: blocked"),
                "...and the verdict itself is not lost by excluding it:\n{text}"
            );
            assert!(
                text.contains("  ssh [Inbound]"),
                "...and a real rule is still reported:\n{text}"
            );
        }

        /// `review --no-ui` on a Windows bundle (#46): the read-only header
        /// comes first, so the report can never be read as this host's own,
        /// and the synthetic default row stays out of it like everywhere else.
        #[test]
        fn a_windows_review_says_whose_firewall_it_describes() {
            let synthetic = crate::default_policy::row(
                crate::default_policy::Verdict::Drop,
                "Domain,Private,Public",
                "Domain: DefaultInboundAction is Block",
                "everything else".into(),
            );
            let mut res = result(vec![row(rule("ssh", None)), synthetic], None);
            res.ctx.events_processed = 12;
            res.ctx.unmatched_events = 3;
            res.ctx.note = "Reviewing an export from WIN-PC".into();
            let text = crate::windows_review_text(&res, "WIN-PC (Windows) collected 2026-12-24");

            assert!(
                text.starts_with(
                    "Reviewing: WIN-PC (Windows) collected 2026-12-24\n\
                     Read-only — this describes another machine's firewall.\n"
                ),
                "{text}"
            );
            assert!(
                text.contains("Ingested 12 events (3 unattributed)."),
                "{text}"
            );
            assert!(
                text.contains("Note: Reviewing an export from WIN-PC"),
                "{text}"
            );
            assert!(text.contains("  ssh [Inbound]"), "{text}");
            assert!(!text.contains("(default) everything else"), "{text}");
        }

        /// The header `review --no-ui` prints over a Windows bundle names the
        /// collecting host as its manifest records it (#46): detection hands the
        /// parsed `collect::Manifest` on, and the band is built from that.
        #[test]
        fn a_detected_windows_bundle_heads_its_review_with_the_source_host() {
            use std::io::Write;
            let dir = std::env::temp_dir().join(format!("fb-review-band-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("b.zip");
            {
                let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
                let opt = zip::write::SimpleFileOptions::default();
                z.start_file("manifest.json", opt).unwrap();
                z.write_all(
                    br#"{"schema":1,"hostname":"WIN-PC","os":"Windows 11","collected_at":"2026-12-24T00:00:00Z","firebreak_version":"0.7.90","collector":"exe"}"#,
                )
                .unwrap();
                z.start_file("events.evtx", opt).unwrap();
                z.write_all(b"ElfFile\0fake").unwrap();
                z.finish().unwrap();
            }
            let kind = crate::review::detect(&path);
            let _ = std::fs::remove_dir_all(&dir);
            let m = match kind.expect("a Windows bundle is recognised") {
                crate::review::BundleKind::Windows(m) => m,
                crate::review::BundleKind::Totals => panic!("routed to the totals reader"),
            };
            let source = crate::windows_review_source(&m);
            assert_eq!(source, "WIN-PC (Windows 11) collected 2026-12-24T00:00:00Z");
            let text =
                crate::windows_review_text(&result(vec![row(rule("ssh", None))], None), &source);
            assert!(
                text.starts_with(
                    "Reviewing: WIN-PC (Windows 11) collected 2026-12-24T00:00:00Z\n\
                     Read-only — this describes another machine's firewall.\n"
                ),
                "{text}"
            );
        }

        /// A host whose profiles could not be read is reported as unknown,
        /// never as a deny (CLAUDE.md, "The default-inbound row"). Claiming a
        /// block that is not there tells someone an exposed port is shut.
        #[test]
        fn an_unreadable_stance_is_unknown_never_a_deny() {
            let text = crate::wfp_report_text(&result(vec![row(rule("ssh", None))], None));

            assert_eq!(
                text,
                concat!(
                    "Unmatched inbound: could not be determined on this host\n",
                    "\n=== Zero-hit enabled rules (disable candidates) ===\n",
                    "  ssh [Inbound] Allow Any — scope: TCP 22\n",
                    "\n=== Used rules (most hits first) ===\n",
                    "\n=== Baseline flags ===\n",
                )
            );
        }
    }

    /// A minimal Windows bundle in a directory of its own, with `run`'s
    /// arguments for reviewing it as `flag` (`review` prints, `--review`
    /// opens a window).
    #[cfg(not(windows))]
    fn windows_bundle_args(flag: &str, tag: &str) -> (std::path::PathBuf, super::Args) {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("fb-run-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.zip");
        {
            let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
            let opt = zip::write::SimpleFileOptions::default();
            z.start_file("manifest.json", opt).unwrap();
            z.write_all(
                br#"{"schema":1,"hostname":"WIN-PC","os":"Windows","collected_at":"2026-12-24T00:00:00Z","firebreak_version":"0.7.90","collector":"exe"}"#,
            )
            .unwrap();
            z.start_file("events.evtx", opt).unwrap();
            z.write_all(b"ElfFile\0fake").unwrap();
            z.finish().unwrap();
        }
        let mut args = parse(&[flag, path.to_str().unwrap()]);
        args.db_path = dir.join("unused.db");
        (dir, args)
    }

    /// The CLI half of #46, through `run` itself: a bundle `collect` wrote on
    /// Windows used to reach the totals reader and die on a serde error about
    /// `backend`. Off Windows it now gets a one-line answer naming the
    /// platform that can open it, with no context stacked under it.
    #[cfg(not(windows))]
    #[test]
    fn reviewing_a_windows_bundle_here_names_windows_in_one_line() {
        let (dir, mut args) = windows_bundle_args("review", "review");
        // never open the #68 notice window under a test runner
        args.no_ui = true;
        let local = args.review.clone().unwrap().display().to_string();

        let err = super::run_with(args).expect_err("a Windows bundle cannot be replayed here");
        let msg = err.to_string();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.chain().count(), 1, "no context under it: {err:?}");
        assert!(!msg.contains('\n'), "{msg}");
        assert!(msg.contains("Windows audit bundle from WIN-PC"), "{msg}");
        assert!(msg.contains("run firebreak --review <path>"), "{msg}");
        // this host's path names the refused file, never the command to run
        // on the Windows machine (#84)
        assert!(!msg.contains("firebreak review "), "{msg}");
        assert_eq!(msg.matches(local.as_str()).count(), 1, "{msg}");
        assert!(!msg.contains("backend"), "{msg}");
    }

    /// #68 through `run` itself: the refusal reaches the notice window when
    /// no terminal is attached, and only then. `refusal`'s own test covers
    /// the decision; this covers what `run_with` hands it.
    #[cfg(not(windows))]
    #[test]
    fn a_refused_windows_bundle_is_shown_when_no_terminal_is_attached() {
        for (tty, shown) in [(false, true), (true, false)] {
            let (dir, args) = windows_bundle_args("--review", &format!("notice-{tty}"));
            assert!(
                !args.no_ui,
                "the window form, which is what a desktop entry runs"
            );
            super::TEST_STDERR_TTY.with(|t| t.set(Some(tty)));
            super::TEST_NOTICES.with(|n| n.borrow_mut().clear());

            let err = super::run_with(args).expect_err("a Windows bundle cannot be replayed here");
            let notices = super::TEST_NOTICES.with(|n| n.borrow_mut().split_off(0));
            super::TEST_STDERR_TTY.with(|t| t.set(None));
            let _ = std::fs::remove_dir_all(&dir);

            let want = if shown { vec![err.to_string()] } else { vec![] };
            assert_eq!(notices, want, "tty={tty}");
            assert!(err.to_string().contains("WIN-PC"), "{err}");
        }
    }

    #[test]
    fn egui_extras_is_not_a_dependency() {
        // Nothing uses it; dead dependencies are deleted, not carried (#35).
        let manifest = include_str!("../Cargo.toml");
        assert!(!manifest
            .lines()
            .any(|l| l.trim_start().starts_with("egui_extras")));
    }

    #[test]
    fn no_backend_message_names_every_backend() {
        // main's fall-through message once said raw nftables was "not wired
        // up yet" while detection already supported it (#35). Read main's own
        // body, joined across line continuations, so a rewrap cannot fail it.
        let src = include_str!("main.rs");
        let start = src.find("fn run_with(args: Args) -> Result<()> {").unwrap();
        let end = start + src[start..].find("\nfn run_update(").unwrap();
        let body = src[start..end]
            .replace("\\\n", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(body.contains("Firebreak supports ufw, firewalld and raw nftables"));
        assert!(!body.contains("not wired up"));
    }

    /// The packaged install (#45), from the CLI's side: `--install-desktop`,
    /// `--uninstall-desktop` and `--update` against the files a .deb, .rpm
    /// or Arch package ships.
    #[cfg(target_os = "linux")]
    mod packaged_install {
        use crate::desktop::{
            desktop_entry, install_under, launcher_script, ownership_under, under, uninstall_under,
            Ownership, DESKTOP_FILE, ICON_FILE, LAUNCHER, PACKAGE_MARKER, SELF_INSTALLED,
        };
        use crate::update::{package_manager_for, Manager, PACKAGED_EXE};
        use std::path::{Path, PathBuf};

        /// A scratch root holding a fake binary to point the launcher at.
        fn scratch(tag: &str) -> (PathBuf, PathBuf) {
            let root =
                std::env::temp_dir().join(format!("fb-desktop-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let exe = under(&root, "/usr/local/bin/firebreak");
            std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
            std::fs::write(&exe, b"binary").unwrap();
            (root, exe)
        }

        fn put(root: &Path, path: &str, body: &str) {
            let p = under(root, path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }

        fn read(root: &Path, path: &str) -> String {
            std::fs::read_to_string(under(root, path)).unwrap()
        }

        /// Nothing there, or our own launcher: written, and rewritten to
        /// follow the binary.
        #[test]
        fn install_writes_a_fresh_entry_and_rewrites_its_own() {
            let (root, exe) = scratch("own");
            assert_eq!(ownership_under(&root), Ownership::Absent);
            install_under(&root, &exe).unwrap();
            assert_eq!(ownership_under(&root), Ownership::SelfInstalled);
            assert_eq!(read(&root, DESKTOP_FILE), desktop_entry());
            assert!(under(&root, ICON_FILE).exists());

            let moved = under(&root, "/opt/fb/firebreak");
            std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
            std::fs::write(&moved, b"binary").unwrap();
            install_under(&root, &moved).unwrap();
            assert!(read(&root, LAUNCHER).contains(&format!("EXE={}\n", moved.display())));

            uninstall_under(&root).unwrap();
            for path in [DESKTOP_FILE, ICON_FILE, LAUNCHER] {
                assert!(!under(&root, path).exists(), "{path} left behind");
            }
            let _ = std::fs::remove_dir_all(&root);
        }

        /// The defect from #45's real-host test (C5): a portable copy
        /// rewrote the package's launcher, pointing the packaged menu entry
        /// at itself and losing the polkit message. With the marker present
        /// nothing changes.
        #[test]
        fn a_package_owned_entry_is_never_written_or_removed() {
            let (root, exe) = scratch("pkg");
            let launcher = include_str!("../packaging/firebreak-launch");
            put(&root, PACKAGE_MARKER, "apt\n");
            put(&root, LAUNCHER, launcher);
            put(&root, DESKTOP_FILE, &desktop_entry());
            assert_eq!(ownership_under(&root), Ownership::Package);

            let msg = install_under(&root, &exe).unwrap();
            assert!(msg.contains("apt manages it"), "{msg}");
            assert_eq!(read(&root, LAUNCHER), launcher);
            assert!(!under(&root, ICON_FILE).exists());

            let err = uninstall_under(&root).unwrap_err().to_string();
            assert!(err.contains("sudo apt remove firebreak"), "{err}");
            assert_eq!(read(&root, LAUNCHER), launcher);
            assert_eq!(read(&root, DESKTOP_FILE), desktop_entry());
            let _ = std::fs::remove_dir_all(&root);
        }

        /// A launcher someone else wrote is neither overwritten nor deleted.
        #[test]
        fn a_foreign_launcher_is_left_alone() {
            let (root, exe) = scratch("foreign");
            put(&root, LAUNCHER, "#!/bin/sh\nexec something-else\n");
            assert_eq!(ownership_under(&root), Ownership::Foreign);
            assert!(install_under(&root, &exe).is_err());
            assert!(uninstall_under(&root).is_err());
            assert_eq!(read(&root, LAUNCHER), "#!/bin/sh\nexec something-else\n");

            // a desktop file alone counts only if it is exactly ours
            let (root2, _) = scratch("foreign-entry");
            put(&root2, DESKTOP_FILE, "[Desktop Entry]\nName=Other\n");
            assert_eq!(ownership_under(&root2), Ownership::Foreign);
            put(&root2, DESKTOP_FILE, &desktop_entry());
            assert_eq!(ownership_under(&root2), Ownership::SelfInstalled);
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&root2);
        }

        /// The packaged desktop file is a file the package database owns,
        /// but it must be the entry `--install-desktop` writes, or the two
        /// installs would launch differently.
        #[test]
        fn the_packaged_entry_is_the_one_install_desktop_writes() {
            assert_eq!(
                include_str!("../packaging/firebreak.desktop"),
                desktop_entry()
            );
            let nfpm = include_str!("../packaging/nfpm.yaml");
            assert!(nfpm.contains(&format!(
                "src: ./packaging/firebreak.desktop\n    dst: {DESKTOP_FILE}\n"
            )));
        }

        /// The package's launcher must not read as one `--install-desktop`
        /// wrote, or a portable copy would treat it as its own to rewrite.
        #[test]
        fn the_packaged_launcher_does_not_claim_to_be_self_installed() {
            let launcher = include_str!("../packaging/firebreak-launch");
            assert!(launcher_script("/usr/local/bin/firebreak").contains(SELF_INSTALLED));
            assert!(!launcher.contains(SELF_INSTALLED));
        }

        /// The polkit action is what turns the prompt from a raw command
        /// line into a sentence (#45, C1). It only applies when pkexec runs
        /// exactly the annotated path, so the entry's `Exec`, the launcher
        /// the package installs there, the helper and the policy all have
        /// to agree.
        #[test]
        fn the_desktop_entry_elevates_through_the_policys_helper() {
            let nfpm = include_str!("../packaging/nfpm.yaml");
            let policy = include_str!("../packaging/org.firebreak.policy");
            let launcher = include_str!("../packaging/firebreak-launch");
            let elevated = include_str!("../packaging/firebreak-elevated");
            let helper = "/usr/libexec/firebreak-elevated";
            assert!(desktop_entry().contains(&format!("Exec={LAUNCHER}\n")));
            assert!(nfpm.contains(&format!(
                "src: ./packaging/firebreak-launch\n    dst: {LAUNCHER}\n"
            )));
            assert!(nfpm.contains(&format!(
                "src: ./packaging/firebreak-elevated\n    dst: {helper}\n"
            )));
            assert!(nfpm.contains(
                "src: ./packaging/org.firebreak.policy\n    \
                 dst: /usr/share/polkit-1/actions/org.firebreak.policy\n"
            ));
            assert!(policy.contains(&format!(
                "<annotate key=\"org.freedesktop.policykit.exec.path\">{helper}</annotate>"
            )));
            assert!(policy.contains(
                "<message>Firebreak needs administrator rights to read firewall counters</message>"
            ));
            assert!(launcher.contains(&format!("exec pkexec {helper}")));
            assert!(elevated.contains(&format!("exec {PACKAGED_EXE} \"$@\"")));
            for var in [
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XDG_RUNTIME_DIR",
                "XAUTHORITY",
            ] {
                assert!(launcher.contains(&format!("\"${{{var}-}}\"")), "{var}");
                assert!(elevated.contains(var), "{var}");
            }
        }

        /// Menus pick the size they draw at, so the package ships 32, 48,
        /// 128 and 256 rather than letting them scale one (#45, C1); the
        /// 256 is the icon `--install-desktop` writes, at the same path.
        #[test]
        fn the_package_ships_every_icon_size() {
            let nfpm = include_str!("../packaging/nfpm.yaml");
            let width = |png: &[u8]| u32::from_be_bytes(png[16..20].try_into().unwrap());
            for (size, png) in [
                (32, &include_bytes!("../assets/icons/firebreak-32.png")[..]),
                (48, &include_bytes!("../assets/icons/firebreak-48.png")[..]),
                (
                    128,
                    &include_bytes!("../assets/icons/firebreak-128.png")[..],
                ),
                (
                    256,
                    &include_bytes!("../assets/icons/firebreak-256.png")[..],
                ),
            ] {
                assert_eq!(width(png), size, "firebreak-{size}.png");
                assert!(nfpm.contains(&format!(
                    "src: ./assets/icons/firebreak-{size}.png\n    dst: \
                     /usr/share/icons/hicolor/{size}x{size}/apps/firebreak.png\n"
                )));
            }
            assert!(nfpm.contains(&format!(
                "src: ./assets/icons/firebreak-256.png\n    dst: {ICON_FILE}\n"
            )));
            assert_eq!(
                crate::ui::APP_ICON_PNG,
                include_bytes!("../assets/icons/firebreak-256.png")
            );
        }

        /// A packaged binary checks but never swaps itself; a portable copy
        /// on the same host — the marker is host-wide — still self-updates
        /// (#45, C5).
        #[test]
        fn only_the_packaged_binary_defers_to_its_package_manager() {
            let packaged = Some(Path::new(PACKAGED_EXE));
            assert_eq!(
                package_manager_for(Some("apt\n"), packaged),
                Some(Manager::Apt)
            );
            assert_eq!(
                package_manager_for(Some("dnf"), packaged),
                Some(Manager::Dnf)
            );
            assert_eq!(
                package_manager_for(Some("pacman\n"), packaged),
                Some(Manager::Pacman)
            );
            assert_eq!(package_manager_for(None, packaged), None, "no marker");
            assert_eq!(package_manager_for(None, None), None, "no marker");
            for portable in ["/usr/local/bin/firebreak", "/tmp/fb-portable"] {
                assert_eq!(
                    package_manager_for(Some("apt\n"), Some(Path::new(portable))),
                    None,
                    "{portable} is not the package's binary"
                );
            }
        }

        /// The marker's presence is what says a package owns the binary, so
        /// a marker that cannot be read or names no known manager still
        /// stops the swap — as it already makes the desktop entry the
        /// package's — and so does a binary path that cannot be resolved.
        #[test]
        fn doubt_about_a_marker_or_the_binary_resolves_to_packaged() {
            let packaged = Some(Path::new(PACKAGED_EXE));
            for text in ["", "\n", "zypper\n", "APT", "apt-get"] {
                assert_eq!(
                    package_manager_for(Some(text), packaged),
                    Some(Manager::Unknown),
                    "{text:?}"
                );
            }
            assert_eq!(package_manager_for(Some("apt\n"), None), Some(Manager::Apt));
            assert!(Manager::Unknown.instruction("1.2.3").contains("1.2.3"));
        }

        /// An unreadable marker is still a marker, to the desktop entry and
        /// the updater alike; a missing one is no marker.
        #[test]
        fn an_unreadable_marker_still_counts() {
            use crate::desktop::marker_under;
            let (root, _) = scratch("marker");
            assert_eq!(marker_under(&root), None);
            // A directory in its place: it exists, and cannot be read.
            std::fs::create_dir_all(under(&root, PACKAGE_MARKER)).unwrap();
            assert_eq!(marker_under(&root).as_deref(), Some(""));
            assert_eq!(ownership_under(&root), Ownership::Package);
            assert_eq!(
                package_manager_for(
                    marker_under(&root).as_deref(),
                    Some(Path::new(PACKAGED_EXE))
                ),
                Some(Manager::Unknown)
            );
            let _ = std::fs::remove_dir_all(&root);
        }

        /// apt or dnf upgrading the package under an open window leaves
        /// /proc/self/exe reading "/usr/bin/firebreak (deleted)"; that is
        /// still the packaged binary.
        #[test]
        fn a_binary_replaced_under_the_running_process_is_still_the_packaged_one() {
            use crate::update::running_exe;
            assert_eq!(
                running_exe(PathBuf::from(format!("{PACKAGED_EXE} (deleted)"))),
                PathBuf::from(PACKAGED_EXE)
            );
            let (root, exe) = scratch("deleted");
            assert_eq!(running_exe(exe.clone()), exe.canonicalize().unwrap());
            let _ = std::fs::remove_dir_all(&root);
        }

        /// `--update` on a packaged install reports the release and the
        /// package manager's command, and never reaches the installer;
        /// `--check-update` says the same and succeeds; a portable copy
        /// still installs (#45, C5).
        #[test]
        fn a_packaged_update_refuses_without_installing() {
            use crate::update::{Release, TEST_PACKAGED};
            use std::cell::Cell;
            let release = Release {
                latest: "9.9.9".into(),
                current: "0.0.1".into(),
                newer: true,
            };
            let installed = Cell::new(false);
            let download = || -> anyhow::Result<crate::update::Installed> {
                installed.set(true);
                Err(anyhow::anyhow!("the installer ran"))
            };

            TEST_PACKAGED.with(|c| c.set(Some(Some(Manager::Apt))));
            let err = crate::run_update_with(&release, true, &download).unwrap_err();
            assert!(err.to_string().contains("apt owns it"), "{err:#}");
            assert!(err.to_string().contains("9.9.9"), "{err:#}");
            assert!(!installed.get(), "--update replaced a package's binary");
            crate::run_update_with(&release, false, &download).unwrap();
            assert!(!installed.get());

            TEST_PACKAGED.with(|c| c.set(Some(None)));
            let err = crate::run_update_with(&release, true, &download).unwrap_err();
            assert!(installed.get(), "a portable copy did not update: {err:#}");
            TEST_PACKAGED.with(|c| c.set(None));
        }

        /// The instruction names the file `scripts/release-build.sh` writes,
        /// so the command it prints can be pasted after downloading that
        /// asset.
        #[test]
        fn the_instruction_names_the_released_package_file() {
            let script = include_str!("../scripts/release-build.sh");
            for m in [Manager::Apt, Manager::Dnf, Manager::Pacman] {
                let cmd = m.install_command("${VERSION}");
                let file = cmd.rsplit(['/', ' ']).next().unwrap();
                assert!(
                    script.contains(file),
                    "{file} is not what the release build writes"
                );
                assert!(m.instruction("1.2.3").contains(m.name()));
            }
        }
    }

    /// Runs `parse_args_from` over `FB_PARSE_ARGS` (one argument per line)
    /// in a process of its own, for the arguments that answer and exit
    /// during parsing. Inert unless a test below started it.
    #[test]
    #[ignore = "run as a child by the parse-and-exit tests"]
    fn parse_and_exit_child() {
        let Ok(argv) = std::env::var("FB_PARSE_ARGS") else {
            return;
        };
        parse_args_from(argv.lines().map(String::from));
        std::process::exit(99); // parsing returned instead of exiting
    }

    /// `(exit code, stdout, stderr)` of parsing `argv` in a child.
    pub(super) fn parse_in_child(argv: &[&str]) -> (Option<i32>, String, String) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
                "tests::parse_and_exit_child",
            ])
            .env("FB_PARSE_ARGS", argv.join("\n"))
            .stdin(std::process::Stdio::null())
            .output()
            .expect("re-running this test binary as a child");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[test]
    fn the_version_line_names_the_version_and_the_os() {
        assert_eq!(
            version_line(),
            format!(
                "firebreak {} ({})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS
            )
        );
        assert!(version_line().starts_with("firebreak 0."));
    }

    /// #42: `--version` and `-V` print the version line to stdout and exit
    /// 0 from inside parsing, ahead of the elevation gate and the store.
    #[test]
    fn version_prints_the_version_line_and_exits_0() {
        for flag in ["--version", "-V"] {
            let (code, stdout, stderr) = parse_in_child(&[flag]);
            assert_eq!(code, Some(0), "{flag}: {stdout}{stderr}");
            assert!(
                stdout
                    .lines()
                    .any(|l| l.ends_with(&version_line()) && l.contains("firebreak ")),
                "{flag}: stdout was {stdout:?}"
            );
            assert!(!stderr.contains("unknown argument"), "{flag}: {stderr}");
        }
    }

    #[test]
    fn help_lists_version() {
        let (code, stdout, _) = parse_in_child(&["--help"]);
        assert_eq!(code, Some(0));
        assert!(stdout.contains("--version, -V"), "{stdout}");
        // C5: the elevation line must not claim something false on Linux.
        let windows = help(false);
        assert!(windows.contains("Everything except --help and --version runs elevated"));
        assert!(!windows.contains("except --ui-preview and --help"));
    }

    /// The elevated copy is shown normally only when it opens a window; a
    /// CLI run's copy is hidden and its output comes back over the relay.
    #[test]
    fn only_the_window_paths_open_a_window() {
        for argv in [
            &[][..],
            &["--ui-preview"],
            &["--review", "b.zip"],
            &["--db", "x.db"],
            &["--no-telemetry"],
        ] {
            assert!(parse(argv).opens_window(), "{argv:?}");
        }
        for argv in [
            &["status"][..],
            &["rules"],
            &["report"],
            &["--no-ui"],
            &["review", "b.zip"],
            &["--review", "b.zip", "--no-ui"],
            &["enable"],
            &["restore"],
            &["collect"],
            &["--reset"],
            &["--dump-filters"],
            &["--export-support"],
            &["--check-update"],
            &["--update"],
            &["--telemetry", "status"],
        ] {
            assert!(!parse(argv).opens_window(), "{argv:?}");
        }
    }

    /// The Windows gate (#42, C4): an unelevated run is relayed, never run
    /// here; an elevated one runs; the relay argument is honoured only by an
    /// elevated process. `run` does exactly what this returns.
    #[test]
    fn only_an_elevated_process_runs_and_an_unelevated_one_relays() {
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        for (argv, window) in [(os(&[]), true), (os(&["status", "--json"]), false)] {
            match launch(&argv, false) {
                Launch::Relay { opens_window } => assert_eq!(opens_window, window, "{argv:?}"),
                _ => panic!("unelevated {argv:?} must be relayed"),
            }
            match launch(&argv, true) {
                Launch::Run(args) => assert_eq!(args.status, !window),
                _ => panic!("elevated {argv:?} must run"),
            }
        }
        let relayed = os(&[
            crate::elevation::RELAY_FLAG,
            "firebreak-relay-7-00000000deadbeef",
            "status",
        ]);
        match launch(&relayed, true) {
            Launch::Attach { name, rest } => {
                assert_eq!(name, "firebreak-relay-7-00000000deadbeef");
                assert_eq!(rest, &os(&["status"])[..]);
            }
            _ => panic!("the elevated copy must attach"),
        }
        assert!(matches!(launch(&relayed, false), Launch::Refuse));
    }
}
