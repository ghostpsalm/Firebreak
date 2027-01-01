//! Main window, rebuilt to the "Firebreak UI Concept" design handoff.
//! Fixed bands top-to-bottom: title bar, evidence header, (conditional)
//! warning band, filter bar, rule table (+ optional detail panel), evidence
//! drawer, (conditional) pending-changes footer. Custom row painting keeps
//! the table grid, checkbox intent states, chips, and accent edge bars exact.

use eframe::egui::{self, Align2, Color32, Rect, Stroke, Vec2};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};

use crate::listeners::Listener;
use crate::model::{BaselineFlag, RuleInfo, RuleUsage};
#[cfg(not(target_os = "linux"))]
use crate::pipeline;
use crate::pipeline::{AnalysisResult, UnmatchedRow};

#[cfg(not(target_os = "linux"))]
use crate::firewall_rules;
/// Where the UI worker gets its data. Windows ingests audit events through
/// `pipeline`; Linux reads rule counters through `linux::bridge`. Both expose
/// the same four entry points, so the worker below is written once.
#[cfg(target_os = "linux")]
use crate::linux::bridge as backend;
#[cfg(not(target_os = "linux"))]
use crate::pipeline as backend;
use crate::theme::{self as t};
use crate::time_util;

const ROW_H: f32 = 31.0;
const HEADER_H: f32 = 28.0;
const PAGE_PAD: f32 = 14.0;

pub struct RuleRow {
    pub rule: RuleInfo,
    pub hits: Hits,
    pub flags: Vec<BaselineFlag>,
    pub seen_apps: Vec<String>,
    pub listening: Vec<String>,
    pub target_enabled: bool,
    /// intended scope (edited via the scope chips)
    pub target_scopes: crate::model::ScopeSet,
    pub reviewed: ReviewState,
}

/// What is known about a rule's traffic. There is deliberately no default
/// and no way to read `Unmeasured` as a number: a rule the backend could
/// not count — a firewalld rich rule, an nft rule with no counter — must
/// never render, filter or export as zero hits, because zero invites
/// deleting the rule and unknown does not.
pub enum Hits {
    Unmeasured,
    /// Measured. `None` is a rule with no usage recorded at all: a Windows
    /// rule with no events in the store, or the first-run preview.
    Measured(Option<RuleUsage>),
}

/// User attestation state for a rule. `Stale` = it was reviewed, but the
/// rule's definition has changed since — the mark no longer applies and the
/// rule resurfaces for re-verification.
#[derive(Clone, PartialEq, Default)]
pub enum ReviewState {
    #[default]
    No,
    Stale(String),
    Yes(String),
}

impl ReviewState {
    /// Sort rank: unreviewed first, then stale, then reviewed.
    fn rank(&self) -> u8 {
        match self {
            ReviewState::No => 0,
            ReviewState::Stale(_) => 1,
            ReviewState::Yes(_) => 2,
        }
    }
}

impl RuleRow {
    /// `None` when the rule was not measured, never 0.
    pub fn total_hits(&self) -> Option<i64> {
        match &self.hits {
            Hits::Unmeasured => None,
            Hits::Measured(None) => Some(0),
            Hits::Measured(Some(u)) => Some(u.allow_count + u.block_count),
        }
    }
    /// A genuine disable candidate: measured, never matched, and something
    /// Firebreak could actually switch off. A rule nobody counted is not
    /// zero-hit but unknown; a WFP filter is not a rule at all, so neither
    /// belongs in the list a user works through deleting things from.
    pub(crate) fn is_zero_hit(&self) -> bool {
        self.rule.is_editable() && self.total_hits() == Some(0)
    }
    /// The synthetic catch-all row, which is not a rule: it must not be
    /// counted as one, staged, applied, exported or sorted among them.
    pub(crate) fn is_default_policy(&self) -> bool {
        self.rule.source() == crate::model::RuleSource::DefaultPolicy
    }
    fn orig_scopes(&self) -> crate::model::ScopeSet {
        crate::model::ScopeSet::from_rule(&self.rule, &crate::model::vocabulary())
    }
    fn pending(&self) -> bool {
        self.target_enabled != self.rule.is_enabled() || self.target_scopes != self.orig_scopes()
    }
}

#[derive(Default)]
pub struct AuditContext {
    pub hostname: String,
    /// Which firewall backend the evidence came from — "wfp", "ufw",
    /// "firewalld", "nftables". Shown in the About dialog's facts block, and
    /// empty where it is genuinely not known (a reviewed bundle whose
    /// manifest predates the field).
    pub backend: String,
    pub auditing_active: bool,
    pub collection_started: Option<String>,
    /// When collection was last switched back on after an off period, if it
    /// ever was. The header's "Since" names this rather than the first
    /// start, because the gap means the first start is not continuous
    /// coverage.
    pub collection_resumed: Option<String>,
    pub last_ingest: Option<String>,
    pub events_processed: u64,
    pub unmatched_events: u64,
    pub note: String,
    /// What the host does with inbound traffic no rule matched. `None` where
    /// it was not established — a host whose profiles, chain tail or chain
    /// policy could not be read reports unknown rather than a deny.
    pub default_inbound: Option<DefaultInbound>,
}

/// The host's catch-all inbound verdict, phrased for each place it appears.
#[derive(Clone, Default)]
pub struct DefaultInbound {
    /// Header wording: "Rejected", "Dropped", "Allowed".
    pub headline: String,
    /// Socket-list wording, for a listener no rule matches.
    pub socket_note: String,
    /// Short caption naming where it came from — the header has a row to
    /// share and no room for a line of nft syntax.
    pub source: String,
    /// The long version, verbatim enough to check against the host. Shown on
    /// hover and in the row's detail panel.
    pub detail: String,
}

// ---- workers ----

enum WorkerMsg {
    /// audit state resolved — lets the header show it before the slower
    /// rule enumeration finishes
    AuditState(bool),
    Progress(String),
    /// preliminary result from cached rules, shown instantly; a fresh
    /// Ready follows once the live enumeration completes
    Preliminary(Box<AnalysisResult>),
    NeedsEnable(Box<AnalysisResult>),
    Ready(Box<AnalysisResult>),
    Failed(String),
}

/// Where the self-update flow is, shown in the Updates dialog.
pub(crate) enum UpdateState {
    Idle,
    Checking,
    UpToDate(String),
    Available(crate::update::Release),
    /// Downloading, with however much of it has arrived. A transfer whose
    /// size the server never declared reports bytes and no fraction, rather
    /// than a bar that guesses.
    Downloading(crate::update::Progress),
    Ready(std::path::PathBuf),
    Error(String),
}

/// One planned firewall change, ready to apply and describe.
#[derive(Clone)]
pub(crate) struct PlannedChange {
    pub name: String,
    pub display: String,
    pub kind: ChangeKind,
}

#[derive(Clone)]
pub(crate) enum ChangeKind {
    Disable,
    Enable,
    /// narrow the rule's profile scope; still enabled afterward
    Profiles {
        arg: String,
        // captured for a future revert-to-prior-scope path; not read yet
        #[allow(dead_code)]
        was_enabled: bool,
        removed: String,
    },
}

impl PlannedChange {
    fn new(r: &RuleRow, kind: ChangeKind) -> PlannedChange {
        PlannedChange {
            name: r.rule.name.clone(),
            display: r.rule.display_name.clone(),
            kind,
        }
    }
}

fn removed_labels(orig: &crate::model::ScopeSet, target: &crate::model::ScopeSet) -> String {
    orig.removed_since(target).join(", ")
}

/// The result of one reviewed-mark write, back from its worker.
struct ReviewOutcome {
    /// Rule name, not row index — the table may have been rebuilt since.
    name: String,
    /// What the row becomes if the write succeeded.
    next: ReviewState,
    error: Option<String>,
}

/// Streamed apply progress — one message per step so the footer shows
/// "2 of 3" and rows show per-rule status/failures.
enum ApplyMsg {
    BackupOk(String),
    BackupFailed(String),
    RuleStart { name: String },
    RuleDone { name: String, error: Option<String> },
    Finished,
}

#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Loading,
    NeedsEnable,
    Enabling,
    Ready,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Sockets,
    Unattributed,
    Actions,
}

// ---- bonus / quick actions ----
// Curated bulk operations phrased as plain-English questions. Staging an
// action only edits the intended state (checkboxes / profile chips); the
// changes then ride the normal confirm + backup + Apply pipeline — an
// action can never touch the firewall directly.

pub(crate) enum ActionEffect {
    /// untick the enable checkbox on matching rules
    Disable,
    /// remove the Public profile from matching rules (only when another
    /// profile remains, so the rule never ends up profile-less)
    RemovePublic,
}

pub(crate) struct QuickAction {
    pub title: &'static str,
    pub explain: &'static str,
    pub effect: ActionEffect,
    pub matcher: fn(&RuleRow) -> bool,
    /// needs usage evidence — gated off while auditing is inactive
    pub needs_evidence: bool,
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(needle)
}

fn rule_text_match(r: &RuleRow, needle: &str) -> bool {
    contains_ci(&r.rule.display_name, needle)
        || r.rule
            .group
            .as_deref()
            .is_some_and(|g| contains_ci(g, needle))
}

fn udp_port(r: &RuleRow, port: &str) -> bool {
    r.rule
        .protocol
        .as_deref()
        .is_some_and(|p| p.eq_ignore_ascii_case("udp"))
        && r.rule
            .local_port
            .as_deref()
            .is_some_and(|lp| lp.split(',').any(|p| p == port))
}

fn inbound_allow(r: &RuleRow) -> bool {
    r.rule.direction.eq_ignore_ascii_case("inbound") && r.rule.action.eq_ignore_ascii_case("allow")
}

pub(crate) fn actions_catalog() -> &'static [QuickAction] {
    &[
        QuickAction {
            title: "Disable inbound allow rules with zero observed hits?",
            explain: "The core cleanup: enabled inbound allow rules that no traffic has matched \
                      in the entire collection window. Only trustworthy once collection has \
                      covered weekly/monthly activity — check \"Collecting since\" in the header.",
            effect: ActionEffect::Disable,
            matcher: |r| inbound_allow(r) && r.is_zero_hit(),
            needs_evidence: true,
        },
        QuickAction {
            title: "Not using mDNS device discovery?",
            explain: "mDNS (UDP 5353) lets apps discover printers, Chromecasts and speakers on \
                      the local network. On servers and locked-down desktops it's usually \
                      unneeded inbound exposure.",
            effect: ActionEffect::Disable,
            matcher: |r| rule_text_match(r, "mdns") || udp_port(r, "5353"),
            needs_evidence: false,
        },
        QuickAction {
            title: "Not using UPnP / SSDP discovery?",
            explain: "SSDP (UDP 1900) advertises and discovers UPnP devices — media servers, \
                      smart TVs, routers. Rarely needed on managed machines.",
            effect: ActionEffect::Disable,
            matcher: |r| rule_text_match(r, "ssdp") || udp_port(r, "1900"),
            needs_evidence: false,
        },
        QuickAction {
            title: "Not using LLMNR name resolution?",
            explain: "LLMNR (UDP 5355) is a legacy fallback when DNS fails — and a classic \
                      credential-theft vector (responder attacks). Disable unless you rely on \
                      name resolution without DNS.",
            effect: ActionEffect::Disable,
            matcher: |r| rule_text_match(r, "llmnr") || udp_port(r, "5355"),
            needs_evidence: false,
        },
        QuickAction {
            title: "Not using Windows Remote Assistance?",
            explain: "Remote Assistance rules admit unsolicited help sessions. If your remote \
                      support runs through other tooling, these are dormant inbound doors.",
            effect: ActionEffect::Disable,
            matcher: |r| rule_text_match(r, "remote assistance"),
            needs_evidence: false,
        },
        QuickAction {
            title: "Stop file & printer sharing on Public networks?",
            explain: "Removes the Public profile from File and Printer Sharing rules, so shares \
                      stop being reachable on untrusted networks while Domain/Private keep \
                      working. Rules whose only profile is Public are left alone.",
            effect: ActionEffect::RemovePublic,
            matcher: |r| rule_text_match(r, "file and printer sharing"),
            needs_evidence: false,
        },
    ]
}

impl App {
    /// Rows the action would still change (already-staged rows drop out).
    pub(crate) fn action_pending(&self, a: &QuickAction) -> Vec<usize> {
        // another machine's rules: nothing here may be staged against them
        if self.read_only() || (a.needs_evidence && !self.ctx_info.auditing_active) {
            return Vec::new();
        }
        (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                // staging something Apply can never carry out would show a
                // count of changes that then silently does nothing
                if !r.rule.is_editable() || !r.rule.is_enabled() || !(a.matcher)(r) {
                    return false;
                }
                match a.effect {
                    ActionEffect::Disable => r.target_enabled,
                    ActionEffect::RemovePublic => {
                        r.target_scopes.is_active("Public")
                            && (r.target_scopes.is_active("Domain")
                                || r.target_scopes.is_active("Private"))
                    }
                }
            })
            .collect()
    }

    /// Stage the action into intended state; Apply remains a separate,
    /// confirmed, backup-first step.
    pub(crate) fn stage_action(&mut self, a: &QuickAction) {
        for i in self.action_pending(a) {
            match a.effect {
                ActionEffect::Disable => self.rows[i].target_enabled = false,
                ActionEffect::RemovePublic => self.rows[i].target_scopes.set("Public", false),
            }
        }
    }

    /// How many catalog actions currently have something to stage.
    pub(crate) fn applicable_action_count(&self) -> usize {
        actions_catalog()
            .iter()
            .filter(|a| !self.action_pending(a).is_empty())
            .count()
    }
}

#[derive(PartialEq, Clone, Copy)]
pub(crate) enum Sort {
    // no header wires this up yet; comparator exists for when one does
    #[allow(dead_code)]
    Enabled,
    Name,
    Dir,
    Action,
    Profiles,
    Scope,
    Source,
    Hits,
    LastSeen,
    Apps,
    Listening,
    Reviewed,
}

impl Sort {
    /// Text columns default to ascending (A→Z); counts/time to descending.
    fn default_ascending(self) -> bool {
        !matches!(self, Sort::Hits | Sort::LastSeen)
    }
}

#[derive(PartialEq, Clone, Copy)]
pub(crate) enum DirFilter {
    In,
    Out,
    All,
}

/// User-adjustable widths for the table columns. `name` == 0 means auto
/// (Rule shares the flex with Apps); once the user drags the Rule divider it
/// becomes a fixed width and Apps alone takes the remaining flex. Dragging a
/// header divider updates these.
#[derive(Clone, Copy)]
pub(crate) struct ColWidths {
    pub name: f32,
    pub dir: f32,
    pub action: f32,
    pub profiles: f32,
    pub scope: f32,
    pub source: f32,
    pub hits: f32,
    pub last: f32,
    pub listen: f32,
    pub reviewed: f32,
}

impl Default for ColWidths {
    fn default() -> Self {
        ColWidths {
            name: 0.0,
            dir: 44.0,
            action: 54.0,
            profiles: 118.0,
            scope: 150.0,
            source: 104.0,
            hits: 100.0,
            last: 78.0,
            listen: 132.0,
            reviewed: 78.0,
        }
    }
}

struct ApplyState {
    rx: Receiver<ApplyMsg>,
    total: usize,
    done: usize,
    current: Option<String>,
    backup: Option<String>,
    backup_failed: Option<String>,
    /// per-rule outcome: name -> Ok(()) | Err(msg)
    results: std::collections::HashMap<String, Result<(), String>>,
    finished: bool,
    stop_requested: bool,
}

pub struct App {
    db_path: Option<PathBuf>,
    phase: Phase,
    rows: Vec<RuleRow>,
    unmatched: Vec<UnmatchedRow>,
    listeners: Vec<Listener>,
    ctx_info: AuditContext,
    worker_rx: Option<Receiver<WorkerMsg>>,
    progress: String,

    // filters
    filter_text: String,
    dir_filter: DirFilter,
    only_enabled: bool,
    only_zero_hit: bool,
    only_flagged: bool,
    hide_reviewed: bool,
    /// Scope filter: one entry per scope the host's backend defines, in
    /// display order. Empty on a backend without scopes (ufw), where the
    /// filter row simply does not render.
    scope_filter: Vec<(String, bool)>,
    sort: Sort,
    sort_asc: bool,
    col_w: ColWidths,

    selected: Option<usize>,
    drawer_open: bool,
    tab: Tab,
    audit_checked: bool,

    confirm_open: bool,
    apply: Option<ApplyState>,
    /// The last action's outcome, rendered as a dismissable strip above the
    /// table. Written by every path that can fail; `status_error` decides
    /// whether it reads as a failure or as a receipt.
    status: String,
    status_error: bool,
    /// user acknowledged the young-evidence warning band (dismisses it)
    warning_acked: bool,
    /// persisted drawer height across frames/toggles
    drawer_height: f32,
    settings_open: bool,
    about_open: bool,
    /// The Updates dialog. Its own window, not a section of About — see
    /// `paint::update_box`.
    update_open: bool,
    /// The telemetry consent dialog. Shown unprompted exactly once, on the
    /// first live run of a build that has a collector, and reachable again
    /// from About. Never shown in review or preview: neither is this host,
    /// and neither has a database to record an answer in.
    consent_open: bool,
    /// Cached answer to "are pings on?", for the line About shows. Read once
    /// at launch and updated on answer — never inside the paint loop.
    pub(crate) telemetry_on: bool,
    /// Set when the window is showing a bundle from another machine:
    /// "<host> (<os>) collected <when>". Its presence is what makes the
    /// window read-only — see [`App::read_only`].
    review_source: Option<String>,
    /// Reviewed-mark writes in flight, by rule name.
    review_pending: std::collections::HashSet<String>,
    review_tx: std::sync::mpsc::Sender<ReviewOutcome>,
    review_rx: Receiver<ReviewOutcome>,
    /// Kept so a background write can ask for a repaint when it lands.
    /// `None` in tests and preview, where there is no live context.
    egui_ctx: Option<egui::Context>,
    pub(crate) dark_mode: bool,
    pub(crate) update: std::sync::Arc<std::sync::Mutex<UpdateState>>,
    /// lazily-loaded app logo for the title bar
    pub(crate) logo: Option<egui::TextureHandle>,
    /// the same icon at full resolution, for the About dialog's 64px tile
    pub(crate) logo_large: Option<egui::TextureHandle>,
    /// scratch DB for the current .evtx import session (persists across
    /// "Add" imports so multiple machines can be reviewed together)
    import_db: Option<PathBuf>,
    /// Whether the window has been checked against the monitor it opened on
    /// (see [`fit_window`]). Once only: after that the size is the user's.
    fitted_to_monitor: bool,
    /// When the counters were last read, for the repeating refresh.
    #[cfg(target_os = "linux")]
    last_read: std::time::Instant,
}

/// How often the open window re-reads the kernel's counters.
///
/// Linux only. A Linux refresh is a counter read costing milliseconds, so
/// the number on screen can track traffic as it arrives; a Windows refresh
/// re-ingests the Security log and re-enumerates every rule through
/// PowerShell, which is seconds of work and must stay the user's decision.
#[cfg(target_os = "linux")]
const AUTO_REFRESH: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether a background re-read may replace the table right now.
///
/// Each of these is a way the refresh would take something from the user:
/// `absorb` swaps every row out, so a staged change is discarded, and it
/// clears the selection, so an open drawer closes under the cursor.
#[cfg(any(target_os = "linux", test))]
fn auto_refresh_ok(
    phase: Phase,
    worker_busy: bool,
    applying: bool,
    drawer_open: bool,
    menu_open: bool,
    staged_changes: usize,
) -> bool {
    phase == Phase::Ready
        && !worker_busy
        && !applying
        && !drawer_open
        && !menu_open
        && staged_changes == 0
}

impl App {
    fn base(db_path: Option<PathBuf>) -> Self {
        let (review_tx, review_rx) = std::sync::mpsc::channel();
        App {
            db_path,
            phase: Phase::Loading,
            rows: Vec::new(),
            unmatched: Vec::new(),
            listeners: Vec::new(),
            ctx_info: AuditContext::default(),
            worker_rx: None,
            progress: "Detecting audit state…".into(),
            filter_text: String::new(),
            dir_filter: DirFilter::In, // audits start with inbound exposure
            only_enabled: true,
            only_zero_hit: false,
            only_flagged: false,
            hide_reviewed: true,
            scope_filter: crate::model::vocabulary()
                .names
                .iter()
                .map(|n| (n.clone(), true))
                .collect(),
            sort: Sort::Hits,
            sort_asc: false, // hits descending by default (design)
            col_w: ColWidths::default(),
            selected: None,
            drawer_open: false,
            tab: Tab::Sockets,
            audit_checked: false,
            confirm_open: false,
            apply: None,
            status: String::new(),
            status_error: false,
            warning_acked: false,
            drawer_height: 190.0,
            settings_open: false,
            about_open: false,
            update_open: false,
            consent_open: false,
            telemetry_on: false,
            review_source: None,
            review_pending: std::collections::HashSet::new(),
            review_tx,
            review_rx,
            egui_ctx: None,
            dark_mode: false,
            update: std::sync::Arc::new(std::sync::Mutex::new(UpdateState::Idle)),
            logo: None,
            logo_large: None,
            import_db: None,
            fitted_to_monitor: false,
            #[cfg(target_os = "linux")]
            last_read: std::time::Instant::now(),
        }
    }

    /// Load (once) and return the title-bar logo texture.
    pub(crate) fn logo_texture(&mut self, ctx: &egui::Context) -> egui::TextureHandle {
        if let Some(t) = &self.logo {
            return t.clone();
        }
        let bytes = include_bytes!("../assets/icons/firebreak-32.png");
        let (rgba, w, h) = image_rgba(bytes).unwrap_or((vec![0; 4], 1, 1));
        let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
        let tex = ctx.load_texture("logo", img, egui::TextureOptions::LINEAR);
        self.logo = Some(tex.clone());
        tex
    }

    /// The app icon at full resolution, for the 64px tile in About.
    ///
    /// A separate texture from [`App::logo_texture`] on purpose: that one is
    /// the 32px asset for the title bar, and drawing it at 64 would be
    /// visibly soft. This is the same established icon, not a new one.
    pub(crate) fn logo_texture_large(&mut self, ctx: &egui::Context) -> egui::TextureHandle {
        if let Some(t) = &self.logo_large {
            return t.clone();
        }
        let (rgba, w, h) = image_rgba(APP_ICON_PNG).unwrap_or((vec![0; 4], 1, 1));
        let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
        let tex = ctx.load_texture("logo_large", img, egui::TextureOptions::LINEAR);
        self.logo_large = Some(tex.clone());
        tex
    }

    fn new_live(db_path: PathBuf, egui_ctx: egui::Context) -> Self {
        let mut app = App::base(Some(db_path.clone()));
        app.egui_ctx = Some(egui_ctx.clone());
        // One read at launch, not one per frame: About shows this state and
        // opening SQLite inside the paint loop would do it 60 times a second.
        let stored = app.stored_consent();
        app.telemetry_on = stored == Some(crate::telemetry::Consent::Granted);
        app.consent_open = crate::telemetry::configured()
            && !crate::telemetry::env_opted_out()
            && !app.read_only()
            // None means the database would not open, so there is nowhere to
            // record an answer — asking would be a question we then lose.
            && stored == Some(crate::telemetry::Consent::Unasked);
        app.spawn_detect(db_path, egui_ctx);
        app
    }

    /// The telemetry answer on disk, or `None` if the store cannot be read.
    fn stored_consent(&self) -> Option<crate::telemetry::Consent> {
        let db = self.db_path.as_ref()?;
        let store = crate::store::Store::open(db).ok()?;
        Some(crate::telemetry::consent(&store))
    }

    /// Record the operator's telemetry answer and close the dialog.
    ///
    /// Reported through [`App::report`] like any other write, because this
    /// one is the user's decision about their own machine and a silent
    /// failure would leave them believing something untrue about it.
    pub(crate) fn answer_consent(&mut self, granted: bool) {
        self.consent_open = false;
        let answer = if granted {
            crate::telemetry::Consent::Granted
        } else {
            crate::telemetry::Consent::Denied
        };
        let Some(db) = self.db_path.clone() else {
            return;
        };
        let wrote = crate::store::Store::open(&db)
            .and_then(|store| crate::telemetry::set_consent(&store, answer, chrono::Utc::now()));
        match (wrote, granted) {
            (Ok(()), true) => {
                self.telemetry_on = true;
                self.report("Anonymous usage pings are on. Thank you.", false);
            }
            (Ok(()), false) => {
                self.telemetry_on = false;
                self.report("Usage pings stay off.", false);
            }
            // The cached flag is left alone on a failed write — it still
            // reflects what is actually on disk, which is the point of it.
            (Err(e), _) => self.report(format!("Could not save that preference: {e:#}"), true),
        }
    }

    /// Re-read the counters on a timer so the totals track traffic while the
    /// window is open. Unlike [`App::spawn_detect`] the phase stays `Ready`:
    /// the header must not flash "Reading…" every five seconds, and there is
    /// nothing to re-detect — the backend does not change under us.
    #[cfg(target_os = "linux")]
    fn spawn_recount(&mut self, db_path: PathBuf, egui_ctx: egui::Context) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.worker_rx = Some(rx);
        std::thread::spawn(move || {
            let msg = match backend::recount(&db_path) {
                Ok(r) => WorkerMsg::Ready(Box::new(r)),
                Err(e) => WorkerMsg::Failed(format!("{e:#}")),
            };
            let _ = tx.send(msg);
            egui_ctx.request_repaint();
        });
    }

    /// Fire the repeating refresh when it is due and nothing on screen would
    /// lose by it. Also keeps the frame clock alive: without a repaint
    /// request an idle egui window sleeps, and a count that only moves when
    /// the mouse does looks broken.
    #[cfg(target_os = "linux")]
    fn maybe_auto_refresh(&mut self, ctx: &egui::Context) {
        let Some(db) = self.db_path.clone() else {
            return;
        };
        let waited = self.last_read.elapsed();
        if waited < AUTO_REFRESH {
            ctx.request_repaint_after(AUTO_REFRESH - waited);
            return;
        }
        if !auto_refresh_ok(
            self.phase,
            self.worker_rx.is_some(),
            self.apply.is_some() || self.confirm_open,
            self.selected.is_some(),
            self.settings_open || self.about_open,
            self.planned_changes().len(),
        ) {
            // try again on the next tick rather than the next mouse move
            ctx.request_repaint_after(AUTO_REFRESH);
            return;
        }
        self.last_read = std::time::Instant::now();
        self.spawn_recount(db, ctx.clone());
    }

    fn spawn_detect(&mut self, db_path: PathBuf, egui_ctx: egui::Context) {
        self.audit_checked = false;
        let (tx, rx) = std::sync::mpsc::channel();
        self.worker_rx = Some(rx);
        std::thread::spawn(move || {
            let progress = {
                let tx = tx.clone();
                let ctx = egui_ctx.clone();
                move |s: &str| {
                    let _ = tx.send(WorkerMsg::Progress(s.to_string()));
                    ctx.request_repaint();
                }
            };
            // audit state first — cheap, and lets the header settle before
            // the slower rule enumeration
            progress(if cfg!(target_os = "linux") {
                "Detecting firewall backend…"
            } else {
                "Checking Windows audit policy…"
            });
            let enabled = match backend::audit_enabled() {
                Ok(b) => b,
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Failed(format!("{e:#}")));
                    egui_ctx.request_repaint();
                    return;
                }
            };
            let _ = tx.send(WorkerMsg::AuditState(enabled));
            egui_ctx.request_repaint();

            if enabled {
                // instant paint from cached rules while the live query runs
                if let Some(prelim) = backend::quick_cached_result(&db_path) {
                    let _ = tx.send(WorkerMsg::Preliminary(Box::new(prelim)));
                    egui_ctx.request_repaint();
                }
                let msg = match backend::analyze(&db_path, &progress) {
                    Ok(r) => WorkerMsg::Ready(Box::new(r)),
                    Err(e) => WorkerMsg::Failed(format!("{e:#}")),
                };
                let _ = tx.send(msg);
            } else {
                let msg = match backend::rules_only(&db_path, &progress) {
                    Ok(r) => WorkerMsg::NeedsEnable(Box::new(r)),
                    Err(e) => WorkerMsg::Failed(format!("{e:#}")),
                };
                let _ = tx.send(msg);
            }
            egui_ctx.request_repaint();
        });
    }

    /// Flip a rule's reviewed mark and persist it. Reviewing records the
    /// rule's current definition fingerprint; un-reviewing (from either the
    /// reviewed or the stale state) deletes the record.
    pub(crate) fn toggle_reviewed(&mut self, ri: usize) {
        if self.read_only() {
            return;
        }
        let (next, op): (ReviewState, Option<(String, String)>) = {
            let r = &self.rows[ri];
            match r.reviewed {
                ReviewState::Yes(_) => (ReviewState::No, None),
                _ => {
                    // The date the user sees is the date it was *their*
                    // calendar day, not UTC's — near midnight the two differ
                    // and a mark dated tomorrow reads as a bug in the tool.
                    let at = chrono::Local::now().format("%Y-%m-%d").to_string();
                    (
                        ReviewState::Yes(at.clone()),
                        Some((r.rule.fingerprint(), at)),
                    )
                }
            }
        };
        let name = self.rows[ri].rule.name.clone();
        let Some(db) = self.db_path.clone() else {
            // preview mode: nothing to persist to, so nothing can fail
            self.rows[ri].reviewed = next;
            return;
        };

        // A reviewed mark is an attestation — "I looked at this rule and it
        // is fine" — so the dot may only change once the write has actually
        // landed. It is written on a worker because the ingest transaction
        // can hold the write lock for seconds, and blocking the frame for
        // SQLite's busy timeout freezes the whole window on one click.
        self.review_pending.insert(name.clone());
        let tx = self.review_tx.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let result = crate::store::Store::open(&db).and_then(|store| match &op {
                Some((fp, at)) => store.set_reviewed(&name, fp, at),
                None => store.clear_reviewed(&name),
            });
            let _ = tx.send(ReviewOutcome {
                name,
                next,
                error: result.err().map(|e| format!("{e:#}")),
            });
            if let Some(ctx) = ctx {
                ctx.request_repaint();
            }
        });
    }

    /// Whether a row's intended state may be edited right now.
    fn can_stage(&self, ri: usize) -> bool {
        !self.read_only() && self.apply.is_none() && self.rows[ri].rule.is_editable()
    }

    /// The row checkbox: stage the rule on or off.
    pub(crate) fn toggle_target_enabled(&mut self, ri: usize) {
        if !self.can_stage(ri) {
            return;
        }
        self.rows[ri].target_enabled = !self.rows[ri].target_enabled;
    }

    /// A scope chip: stage one scope in or out of the rule.
    pub(crate) fn toggle_target_scope(&mut self, ri: usize, scope: &str) {
        if !self.can_stage(ri) || self.phase != Phase::Ready {
            return;
        }
        self.rows[ri].target_scopes.toggle(scope);
    }

    /// Whether this window may change anything.
    ///
    /// False for a reviewed bundle: those rules belong to another machine,
    /// and their names are that machine's. Applying them here would edit
    /// *this* host's firewall through names that merely look familiar —
    /// Windows rule names are InstanceIDs, so a collision is not far-fetched.
    /// Staging, enabling, stopping and reviewed marks are out for the same
    /// reason: none of them has anything here to act on, and a staged change
    /// leads to a confirm dialog that reads as if it would edit the source.
    pub(crate) fn read_only(&self) -> bool {
        self.review_source.is_some()
    }

    /// Whether any usage evidence exists to show, the one answer the header
    /// and the drawer both read (#67). Windows rows carry everything kept in
    /// the store, including evidence from before a Stop, while
    /// `events_processed` only counts this run; Linux and bundle rows carry
    /// a zero measurement for a measured rule. Asking either alone let the header say
    /// "never collected" over a drawer count, or the drawer show a measured
    /// zero with nothing measured behind it.
    pub(crate) fn evidence_collected(&self) -> bool {
        self.ctx_info.events_processed > 0
            || self
                .rows
                .iter()
                .any(|r| r.total_hits().is_some_and(|n| n > 0))
    }

    /// The bundle being reviewed, if this is a review window.
    pub(crate) fn review_source(&self) -> Option<&str> {
        self.review_source.as_deref()
    }

    /// Report the outcome of an action to the user. Every failure path goes
    /// through here: a silent failure in a tool whose product is evidence is
    /// worse than a loud one.
    pub(crate) fn report(&mut self, text: impl Into<String>, error: bool) {
        self.status = text.into();
        self.status_error = error;
    }

    /// Apply finished reviewed-mark writes.
    ///
    /// Rows are matched by rule name rather than index: a refresh may have
    /// replaced the table between the click and the write landing, and
    /// marking whatever now sits at that index would attest to the wrong
    /// rule.
    fn poll_reviews(&mut self) {
        let mut outcomes = Vec::new();
        while let Ok(o) = self.review_rx.try_recv() {
            outcomes.push(o);
        }
        for o in outcomes {
            self.review_pending.remove(&o.name);
            match o.error {
                None => {
                    if let Some(r) = self.rows.iter_mut().find(|r| r.rule.name == o.name) {
                        r.reviewed = o.next;
                    }
                    self.status.clear();
                    self.status_error = false;
                }
                // the row keeps whatever it showed before: nothing was saved
                Some(e) => self.report(format!("Reviewed status not saved: {e}"), true),
            }
        }
    }

    /// Whether this rule's mark is still being written.
    pub(crate) fn review_in_flight(&self, name: &str) -> bool {
        self.review_pending.contains(name)
    }

    /// Query GitHub for the latest release on a worker thread.
    pub(crate) fn spawn_update_check(&mut self, egui_ctx: egui::Context) {
        *self.update.lock().unwrap() = UpdateState::Checking;
        let slot = self.update.clone();
        std::thread::spawn(move || {
            let next = match crate::update::check() {
                Ok(rel) if rel.newer => UpdateState::Available(rel),
                Ok(rel) => UpdateState::UpToDate(rel.current),
                Err(e) => UpdateState::Error(format!("{e:#}")),
            };
            *slot.lock().unwrap() = next;
            egui_ctx.request_repaint();
        });
    }

    /// Download and stage the newest build on a worker thread.
    pub(crate) fn spawn_update_download(&mut self, egui_ctx: egui::Context) {
        *self.update.lock().unwrap() = UpdateState::Downloading(Default::default());
        let slot = self.update.clone();
        std::thread::spawn(move || {
            let next = {
                let slot = slot.clone();
                let ctx = egui_ctx.clone();
                // Report straight into the shared state. Repainting on every
                // chunk would spin the UI thread for no visible gain, so ask
                // for a frame at most ~20 times a second.
                let last = std::sync::Mutex::new(std::time::Instant::now());
                let sink = move |p: crate::update::Progress| {
                    if let Ok(mut st) = slot.lock() {
                        if matches!(*st, UpdateState::Downloading(_)) {
                            *st = UpdateState::Downloading(p);
                        }
                    }
                    let mut last = last.lock().unwrap();
                    if last.elapsed() >= std::time::Duration::from_millis(50) {
                        *last = std::time::Instant::now();
                        ctx.request_repaint();
                    }
                };
                match crate::update::download_and_install_with(&sink) {
                    Ok(done) => UpdateState::Ready(done.exe),
                    Err(e) => UpdateState::Error(format!("{e:#}")),
                }
            };
            *slot.lock().unwrap() = next;
            egui_ctx.request_repaint();
        });
    }

    /// Analyze events from an imported .evtx file on a worker thread.
    /// `append` = add to the current import session; otherwise start fresh.
    #[cfg(windows)]
    fn spawn_import(&mut self, path: PathBuf, append: bool, egui_ctx: egui::Context) {
        // stable per-process import scratch DB
        let db = self
            .import_db
            .clone()
            .unwrap_or_else(|| crate::syspath::scratch_path("import", "db"));
        self.import_db = Some(db.clone());
        let reset_first = !append;
        self.phase = Phase::Loading;
        self.audit_checked = true;
        self.progress = "Importing events…".into();
        let (tx, rx) = std::sync::mpsc::channel();
        self.worker_rx = Some(rx);
        std::thread::spawn(move || {
            let progress = {
                let tx = tx.clone();
                let ctx = egui_ctx.clone();
                move |s: &str| {
                    let _ = tx.send(WorkerMsg::Progress(s.to_string()));
                    ctx.request_repaint();
                }
            };
            let msg = match pipeline::import_evtx(&db, &path, reset_first, &progress) {
                Ok(r) => WorkerMsg::Ready(Box::new(r)),
                Err(e) => WorkerMsg::Failed(format!("{e:#}")),
            };
            let _ = tx.send(msg);
            egui_ctx.request_repaint();
        });
    }

    /// Open a firebreak-export bundle (another device's rules + events) as a
    /// fresh read-only review session.
    #[cfg(windows)]
    pub(crate) fn spawn_import_bundle(&mut self, path: PathBuf, egui_ctx: egui::Context) {
        let db = crate::syspath::scratch_path("import", "db");
        self.import_db = Some(db.clone());
        self.phase = Phase::Loading;
        self.audit_checked = true;
        self.progress = "Opening bundle…".into();
        let (tx, rx) = std::sync::mpsc::channel();
        self.worker_rx = Some(rx);
        std::thread::spawn(move || {
            let progress = {
                let tx = tx.clone();
                let ctx = egui_ctx.clone();
                move |s: &str| {
                    let _ = tx.send(WorkerMsg::Progress(s.to_string()));
                    ctx.request_repaint();
                }
            };
            let msg = match pipeline::import_bundle(&db, &path, true, &progress) {
                Ok(r) => WorkerMsg::Ready(Box::new(r)),
                Err(e) => WorkerMsg::Failed(format!("{e:#}")),
            };
            let _ = tx.send(msg);
            egui_ctx.request_repaint();
        });
    }

    /// True while reviewing imported data — Apply must stay unavailable
    /// (the changes would hit THIS host's firewall, not the reviewed one).
    pub(crate) fn read_only_session(&self) -> bool {
        self.import_db.is_some()
    }

    /// Turn off Filtering Platform Connection auditing and return to the
    /// first-run (auditing-off) view. Live collection stops.
    /// Stop collecting.
    ///
    /// This used to call the Windows audit-policy API directly and discard
    /// the result, which meant two failures at once: a Windows host whose
    /// policy write failed was told nothing, and on Linux the call could
    /// only ever fail — there is no audit policy there — so Stop silently
    /// did nothing while the shadow counter table stayed installed. It now
    /// goes through the platform's own stop path and says what happened.
    fn stop_auditing(&mut self, egui_ctx: &egui::Context) {
        if self.read_only() {
            return;
        }
        let Some(db) = self.db_path.clone() else {
            self.report("Preview mode — there is nothing to stop.", false);
            return;
        };
        match backend::stop_collection(&db) {
            Ok(msg) => self.report(msg, false),
            Err(e) => {
                // Collection is still running: say so rather than dropping
                // back to the first-run screen, which would claim otherwise.
                self.report(format!("Could not stop collecting: {e:#}"), true);
                return;
            }
        }
        self.import_db = None;
        self.phase = Phase::Loading;
        self.spawn_detect(db, egui_ctx.clone());
    }

    fn new_ready(
        rows: Vec<RuleRow>,
        ctx_info: AuditContext,
        unmatched: Vec<UnmatchedRow>,
        listeners: Vec<Listener>,
    ) -> Self {
        let mut app = App::base(None);
        app.phase = Phase::Ready;
        app.rows = rows;
        app.ctx_info = ctx_info;
        app.unmatched = unmatched;
        app.listeners = listeners;
        app.drawer_open = false; // starts collapsed
        app.audit_checked = true;
        app.progress.clear();
        // preview-only state overrides for screenshotting non-default screens
        match std::env::var("FIREBREAK_PREVIEW_STATE").as_deref() {
            Ok("firstrun") => {
                app.phase = Phase::NeedsEnable;
                app.ctx_info.auditing_active = false;
                for r in &mut app.rows {
                    if let Hits::Measured(u) = &mut r.hits {
                        *u = None;
                    }
                    r.target_enabled = r.rule.is_enabled();
                }
            }
            Ok("modal") => app.confirm_open = true,
            Ok("settings") => app.settings_open = true,
            Ok("actions") => {
                app.drawer_open = true;
                app.tab = Tab::Actions;
                app.drawer_height = 300.0;
            }
            Ok("about") => app.about_open = true,
            Ok("update") => {
                app.about_open = true;
                *app.update.lock().unwrap() = UpdateState::Available(crate::update::Release {
                    latest: "0.5.4.1287".into(),
                    current: crate::pipeline::version_string(),
                    newer: true,
                });
            }
            Ok("selected") => app.selected = Some(0),
            Ok("profiles") => {
                // demo: remove Public from a multi-profile rule + a disable
                for r in app.rows.iter_mut() {
                    if r.rule.display_name.contains("File and Printer") {
                        r.target_scopes.set("Public", false);
                    }
                }
                app.confirm_open = true;
            }
            _ => {}
        }
        app
    }

    fn start_enable(&mut self, egui_ctx: &egui::Context) {
        if self.read_only() {
            return;
        }
        let Some(db_path) = self.db_path.clone() else {
            self.report("Preview mode — enable is disabled.", false);
            return;
        };
        self.phase = Phase::Enabling;
        self.progress = "Enabling connection auditing…".into();
        let (tx, rx) = std::sync::mpsc::channel();
        self.worker_rx = Some(rx);
        let egui_ctx = egui_ctx.clone();
        std::thread::spawn(move || {
            let progress = {
                let tx = tx.clone();
                let ctx = egui_ctx.clone();
                move |s: &str| {
                    let _ = tx.send(WorkerMsg::Progress(s.to_string()));
                    ctx.request_repaint();
                }
            };
            let msg = match backend::enable_collection(&db_path, &progress)
                .and_then(|()| backend::analyze(&db_path, &progress))
            {
                Ok(r) => WorkerMsg::Ready(Box::new(r)),
                Err(e) => WorkerMsg::Failed(format!("{e:#}")),
            };
            let _ = tx.send(msg);
            egui_ctx.request_repaint();
        });
    }

    fn poll_worker(&mut self) {
        // drain into a local buffer so message handlers can take &mut self
        let mut msgs = Vec::new();
        if let Some(rx) = &self.worker_rx {
            loop {
                match rx.try_recv() {
                    Ok(m) => msgs.push(m),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.worker_rx = None;
                        break;
                    }
                }
            }
        }
        for m in msgs {
            match m {
                WorkerMsg::AuditState(b) => {
                    self.ctx_info.auditing_active = b;
                    self.audit_checked = true;
                }
                WorkerMsg::Progress(s) => self.progress = s,
                WorkerMsg::Preliminary(r) => {
                    // show cached rules immediately; phase stays Loading so
                    // the header still signals a refresh is in flight
                    self.absorb(*r);
                }
                WorkerMsg::NeedsEnable(r) => {
                    self.absorb(*r);
                    self.phase = Phase::NeedsEnable;
                    self.worker_rx = None;
                }
                WorkerMsg::Ready(r) => {
                    let ev = r.ctx.events_processed;
                    let un = r.ctx.unmatched_events;
                    self.absorb(*r);
                    // any completed read restarts the clock, so a manual
                    // refresh is not chased by an automatic one
                    #[cfg(target_os = "linux")]
                    {
                        self.last_read = std::time::Instant::now();
                    }
                    self.phase = Phase::Ready;
                    self.report(format!("Ingested {ev} events ({un} unattributed)."), false);
                    self.worker_rx = None;
                }
                WorkerMsg::Failed(e) => {
                    self.phase = if self.phase == Phase::Enabling {
                        Phase::NeedsEnable
                    } else {
                        Phase::Ready
                    };
                    self.report(format!("Error: {e}"), true);
                    self.worker_rx = None;
                }
            }
        }
    }

    fn absorb(&mut self, r: AnalysisResult) {
        self.rows = r.rows;
        self.ctx_info = r.ctx;
        self.unmatched = r.unmatched;
        self.listeners = r.listeners;
        self.progress.clear();
        self.selected = None;
    }

    // ---- pending / apply ----

    /// All pending changes as a concrete apply plan.
    fn planned_changes(&self) -> Vec<PlannedChange> {
        let mut out = Vec::new();
        // Nothing staged in a review window may become a plan: no footer, no
        // confirm dialog, nothing for `start_apply` to carry out.
        if self.read_only() {
            return out;
        }
        for r in &self.rows {
            // A WFP filter is not a rule anyone can change; it appears in the
            // table only to explain traffic. It must never reach a plan.
            if !r.rule.is_editable() {
                continue;
            }
            let orig = r.orig_scopes();
            let was_enabled = r.rule.is_enabled();
            // whole-rule off wins over any profile edit
            if !r.target_enabled || r.target_scopes.is_empty() {
                if was_enabled {
                    out.push(PlannedChange::new(r, ChangeKind::Disable));
                }
                continue;
            }
            // enabled target
            if r.target_scopes != orig {
                let arg = r.target_scopes.to_arg().unwrap_or_else(|| "Any".into());
                out.push(PlannedChange::new(
                    r,
                    ChangeKind::Profiles {
                        arg,
                        was_enabled,
                        removed: removed_labels(&orig, &r.target_scopes),
                    },
                ));
            } else if !was_enabled {
                out.push(PlannedChange::new(r, ChangeKind::Enable));
            }
        }
        out
    }

    fn pending_counts(&self) -> (usize, usize, usize) {
        let mut dis = 0;
        let mut en = 0;
        let mut scope = 0;
        for c in self.planned_changes() {
            match c.kind {
                ChangeKind::Disable => dis += 1,
                ChangeKind::Enable => en += 1,
                ChangeKind::Profiles { .. } => scope += 1,
            }
        }
        (dis, en, scope)
    }

    /// Coverage/evidence-age assessment → warning band. Some(hours) when
    /// evidence is younger than the meaningful window.
    fn young_evidence_hours(&self) -> Option<f64> {
        if !self.ctx_info.auditing_active {
            return None;
        }
        let started = self.ctx_info.collection_started.as_deref()?;
        let hours = time_util::hours_since(started)?;
        if hours < 24.0 * 7.0 {
            Some(hours)
        } else {
            None
        }
    }

    fn revert_all(&mut self) {
        for r in &mut self.rows {
            r.target_enabled = r.rule.is_enabled();
            r.target_scopes =
                crate::model::ScopeSet::from_rule(&r.rule, &crate::model::vocabulary());
        }
    }

    fn start_apply(&mut self, egui_ctx: &egui::Context) {
        if self.read_only() {
            self.report(
                "This is another machine's audit — Firebreak will not change rules from here.",
                true,
            );
            return;
        }
        let plan = self.planned_changes();
        if plan.is_empty() {
            return;
        }
        // Marked here rather than on completion: "this install applies
        // changes" is the fact worth knowing, and a partial apply is still
        // an apply. Best effort, and silent — see `telemetry::mark`.
        if let Some(db) = &self.db_path {
            if let Ok(store) = crate::store::Store::open(db) {
                crate::telemetry::mark(&store, crate::telemetry::Feature::Apply);
            }
        }
        let total = plan.len();
        let all_rules: Vec<RuleInfo> = self.rows.iter().map(|r| r.rule.clone()).collect();
        let db_path = self.db_path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.apply = Some(ApplyState {
            rx,
            total,
            done: 0,
            current: None,
            backup: None,
            backup_failed: None,
            results: std::collections::HashMap::new(),
            finished: false,
            stop_requested: false,
        });
        let egui_ctx = egui_ctx.clone();
        std::thread::spawn(move || {
            match platform_backup(&all_rules, db_path.as_deref()) {
                Ok(path) => {
                    let _ = tx.send(ApplyMsg::BackupOk(path.display().to_string()));
                }
                Err(e) => {
                    let _ = tx.send(ApplyMsg::BackupFailed(format!("{e:#}")));
                    let _ = tx.send(ApplyMsg::Finished);
                    egui_ctx.request_repaint();
                    return;
                }
            }
            for change in plan {
                let _ = tx.send(ApplyMsg::RuleStart {
                    name: change.name.clone(),
                });
                egui_ctx.request_repaint();
                let result = platform_apply(&change);
                let _ = tx.send(ApplyMsg::RuleDone {
                    name: change.name,
                    error: result.err().map(|e| format!("{e:#}")),
                });
                egui_ctx.request_repaint();
            }
            let _ = tx.send(ApplyMsg::Finished);
            egui_ctx.request_repaint();
        });
    }

    fn poll_apply(&mut self, ctx: &egui::Context) {
        let Some(apply) = &mut self.apply else { return };
        let mut newly_committed: Vec<String> = Vec::new();
        loop {
            match apply.rx.try_recv() {
                Ok(ApplyMsg::BackupOk(p)) => apply.backup = Some(p),
                Ok(ApplyMsg::BackupFailed(e)) => apply.backup_failed = Some(e),
                Ok(ApplyMsg::RuleStart { name }) => apply.current = Some(name),
                Ok(ApplyMsg::RuleDone { name, error }) => {
                    apply.done += 1;
                    apply.current = None;
                    match error {
                        None => {
                            apply.results.insert(name.clone(), Ok(()));
                            newly_committed.push(name);
                        }
                        Some(e) => {
                            apply.results.insert(name, Err(e));
                        }
                    }
                }
                Ok(ApplyMsg::Finished) => apply.finished = true,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    apply.finished = true;
                    break;
                }
            }
        }
        // commit saved state for succeeded rules so their controls settle to
        // the applied reality (enabled state + profile scope)
        for name in newly_committed {
            if let Some(r) = self.rows.iter_mut().find(|r| r.rule.name == name) {
                let effective_enabled = r.target_enabled && !r.target_scopes.is_empty();
                r.rule.enabled = if effective_enabled { "True" } else { "False" }.into();
                r.target_enabled = effective_enabled;
                if effective_enabled {
                    r.rule.profile = r.target_scopes.to_arg().unwrap_or_else(|| "Any".into());
                }
            }
        }
        if !apply.finished {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        } else {
            // keep the ApplyState around if any failures remain (partial-
            // failure footer); otherwise clear back to normal
            let any_fail = apply.results.values().any(|r| r.is_err());
            let backup_failed = apply.backup_failed.is_some();
            if !any_fail && !backup_failed {
                let n = apply.done;
                self.apply = None;
                self.report(format!("Applied {n} change(s)."), false);
            }
        }
    }

    fn apply_running(&self) -> bool {
        self.apply.as_ref().is_some_and(|a| !a.finished)
    }
    fn apply_partial_failure(&self) -> bool {
        self.apply.as_ref().is_some_and(|a| {
            a.finished && (a.results.values().any(|r| r.is_err()) || a.backup_failed.is_some())
        })
    }

    /// How many actual rules there are. The catch-all row is displayed among
    /// them but is not one of them, and counting it would overstate the rule
    /// set by one on every host.
    pub(crate) fn rule_count(&self) -> usize {
        self.rows.iter().filter(|r| !r.is_default_policy()).count()
    }

    // ---- filtering ----

    /// Scope names currently ticked in the filter row. An empty vocabulary
    /// yields an empty list, which `applies_to_scopes` reads as "no scope
    /// concept — show everything" rather than "nothing selected".
    fn scope_filter_selected(&self) -> Vec<String> {
        self.scope_filter
            .iter()
            .filter(|(_, on)| *on)
            .map(|(n, _)| n.clone())
            .collect()
    }

    fn visible(&self) -> Vec<usize> {
        let needle = self.filter_text.to_lowercase();
        let mut idx: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                match self.dir_filter {
                    DirFilter::In if !r.rule.direction.eq_ignore_ascii_case("inbound") => {
                        return false
                    }
                    DirFilter::Out if !r.rule.direction.eq_ignore_ascii_case("outbound") => {
                        return false
                    }
                    _ => {}
                }
                if self.only_enabled && !r.rule.is_enabled() {
                    return false;
                }
                if self.only_zero_hit && (!r.is_zero_hit() || !self.ctx_info.auditing_active) {
                    return false;
                }
                if self.only_flagged && r.flags.is_empty() {
                    return false;
                }
                if self.hide_reviewed && matches!(r.reviewed, ReviewState::Yes(_)) {
                    return false;
                }
                if !r
                    .rule
                    .applies_to_scopes(&crate::model::vocabulary(), &self.scope_filter_selected())
                {
                    return false;
                }
                if needle.is_empty() {
                    return true;
                }
                r.rule.display_name.to_lowercase().contains(&needle)
                    || r.rule
                        .group
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&needle)
                    || r.rule
                        .program
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&needle)
                    || r.seen_apps
                        .iter()
                        .any(|a| a.to_lowercase().contains(&needle))
                    || r.listening
                        .iter()
                        .any(|l| l.to_lowercase().contains(&needle))
            })
            .collect();
        idx.sort_by(|&a, &b| {
            let (ra, rb) = (&self.rows[a], &self.rows[b]);
            // The catch-all sits under every rule, in every sort and either
            // direction — it is the floor, not a competitor for the top of
            // the list.
            if ra.is_default_policy() != rb.is_default_policy() {
                return ra.is_default_policy().cmp(&rb.is_default_policy());
            }
            let ord = match self.sort {
                Sort::Enabled => ra.rule.is_enabled().cmp(&rb.rule.is_enabled()),
                Sort::Name => ra
                    .rule
                    .display_name
                    .to_lowercase()
                    .cmp(&rb.rule.display_name.to_lowercase()),
                Sort::Dir => ra.rule.direction.cmp(&rb.rule.direction),
                Sort::Action => ra.rule.action.cmp(&rb.rule.action),
                Sort::Profiles => ra.rule.profile.cmp(&rb.rule.profile),
                Sort::Scope => crate::listeners::scope_summary(&ra.rule)
                    .cmp(&crate::listeners::scope_summary(&rb.rule)),
                Sort::Source => ra.rule.source_label().cmp(&rb.rule.source_label()),
                Sort::Hits => ra.total_hits().cmp(&rb.total_hits()),
                Sort::LastSeen => {
                    let last = |r: &RuleRow| match &r.hits {
                        Hits::Measured(Some(u)) => u.last_seen.clone(),
                        Hits::Measured(None) | Hits::Unmeasured => None,
                    };
                    last(ra).cmp(&last(rb))
                }
                Sort::Apps => ra
                    .seen_apps
                    .join(",")
                    .to_lowercase()
                    .cmp(&rb.seen_apps.join(",").to_lowercase()),
                Sort::Listening => ra.listening.join(",").cmp(&rb.listening.join(",")),
                Sort::Reviewed => ra.reviewed.rank().cmp(&rb.reviewed.rank()),
            };
            if self.sort_asc {
                ord
            } else {
                ord.reverse()
            }
        });
        idx
    }
}

// ─────────────────────────────────────────────────────────────────────────
// rendering
// ─────────────────────────────────────────────────────────────────────────

mod paint;
mod renderer;

#[cfg(test)]
mod action_tests;

#[cfg(test)]
mod review_tests;

#[cfg(test)]
mod window_tests;

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.poll_reviews();
        self.poll_apply(ctx);
        #[cfg(target_os = "linux")]
        self.maybe_auto_refresh(ctx);
        self.fit_to_monitor(ctx);
        paint::window(self, ctx);
    }
}

impl App {
    /// Shrink and centre the window, once, if its opening size does not fit
    /// the monitor. Waits for the first frame that knows the monitor size —
    /// nothing reports it before the window exists.
    fn fit_to_monitor(&mut self, ctx: &egui::Context) {
        if self.fitted_to_monitor {
            return;
        }
        let Some(monitor) = ctx.input(|i| i.viewport().monitor_size) else {
            return;
        };
        self.fitted_to_monitor = true;
        if let Some(fit) = fit_window(monitor) {
            ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(fit.min));
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(fit.size));
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(fit.pos));
        }
    }
}

/// The size the window asks for, in points.
const WINDOW_SIZE: Vec2 = Vec2::new(1460.0, 900.0);
/// The smallest the window may be resized to, in points.
const WINDOW_MIN: Vec2 = Vec2::new(1000.0, 620.0);
/// What the desktop keeps for itself around the window. The window is
/// centred, so each side gets half: room for a 72px Ubuntu dock on either
/// side, and for a 32px GNOME top bar or a 48px Windows taskbar at top or
/// bottom. winit cannot report the real work area, and Wayland cannot report
/// anything before the window opens, so this is an allowance, not a reading.
const WINDOW_RESERVE: Vec2 = Vec2::new(144.0, 112.0);

/// Geometry that keeps the window, title bar included, on a small monitor.
#[derive(Debug, Clone, Copy, PartialEq)]
struct WindowFit {
    min: Vec2,
    size: Vec2,
    pos: egui::Pos2,
}

/// `None` when the opening size already fits the monitor's work area, so a
/// window that fits is left exactly as the OS placed it. The title bar is
/// drawn by us (`with_decorations(false)`), so an oversized window loses
/// the only way to move it.
fn fit_window(monitor: Vec2) -> Option<WindowFit> {
    let usable = (monitor - WINDOW_RESERVE).max(Vec2::splat(1.0));
    if WINDOW_SIZE.x <= usable.x && WINDOW_SIZE.y <= usable.y {
        return None;
    }
    let size = WINDOW_SIZE.min(usable);
    Some(WindowFit {
        min: WINDOW_MIN.min(size),
        size,
        pos: ((monitor - size) / 2.0).max(Vec2::ZERO).to_pos2(),
    })
}

// ---- entry points ----

/// The application icon, embedded once and used twice: as the window's own
/// icon here, and as the file the Linux icon theme needs when a desktop
/// entry is installed (see [`crate::desktop`]).
pub const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icons/firebreak-256.png");

fn app_icon() -> egui::IconData {
    // 256px PNG embedded in the binary; decoded to RGBA for the window icon
    let bytes = APP_ICON_PNG;
    match image_rgba(bytes) {
        Some((rgba, w, h)) => egui::IconData {
            rgba,
            width: w,
            height: h,
        },
        None => egui::IconData {
            rgba: vec![0; 4],
            width: 1,
            height: 1,
        },
    }
}

/// Minimal PNG → RGBA decode (avoids pulling a full image crate).
fn image_rgba(png: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    let decoder = png::Decoder::new(png);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    buf.truncate(info.buffer_size());
    // ensure RGBA8
    match info.color_type {
        png::ColorType::Rgba => Some((buf, info.width, info.height)),
        png::ColorType::Rgb => {
            let rgba = buf
                .chunks(3)
                .flat_map(|c| [c[0], c[1], c[2], 255])
                .collect();
            Some((rgba, info.width, info.height))
        }
        _ => None,
    }
}

/// Render-scale for screenshot/QA runs: FIREBREAK_PPP=2 renders the whole UI
/// at 2x pixel density (window physical size scales to match). Default 1.
pub(crate) fn render_scale() -> f32 {
    std::env::var("FIREBREAK_PPP")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|p| (0.5..=4.0).contains(p))
        .unwrap_or(1.0)
}

fn native_options() -> eframe::NativeOptions {
    let s = render_scale();
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(WINDOW_SIZE * s)
            .with_min_inner_size(WINDOW_MIN * s)
            .with_decorations(false) // custom title bar (see paint::titlebar)
            .with_resizable(true)
            .with_icon(std::sync::Arc::new(app_icon()))
            .with_title("Firebreak"),
        ..Default::default()
    }
}

/// Every window opens through here, so the console hand-off cannot be
/// missed by one of them: a Start Menu launch must not leave an empty
/// console window behind the app (see `console`).
///
/// It tries each renderer in `order` until one opens (#39), and if none
/// does it says so where the user can see it rather than exiting silently.
/// `launch` is the seam the tests replace; the live path is [`launch`].
fn open_window(
    order: &[renderer::Backend],
    mut launch: impl FnMut(renderer::Backend, eframe::AppCreator<'static>) -> Result<(), String>,
    app: impl FnOnce(&eframe::CreationContext<'_>) -> Box<dyn eframe::App> + 'static,
) -> anyhow::Result<()> {
    crate::console::release_owned_console();
    // eframe's creator is FnOnce and gone after one `run_native`, but it is
    // called only once a painter is up, so a failed attempt leaves `app`
    // here for the next one.
    let app = std::rc::Rc::new(std::cell::RefCell::new(Some(app)));
    let mut tried = Vec::new();
    for &backend in order {
        let slot = std::rc::Rc::clone(&app);
        let creator: eframe::AppCreator<'static> = Box::new(move |cc| {
            let make = slot.borrow_mut().take().ok_or("window already created")?;
            Ok(make(cc))
        });
        match launch(backend, creator) {
            Ok(()) => return Ok(()),
            Err(e) => tried.push((backend, e)),
        }
    }
    let message = renderer::failure_message(&tried);
    renderer::show_failure(&message);
    Err(anyhow::anyhow!(message))
}

/// One real attempt: the window, through `backend`.
fn launch(backend: renderer::Backend, app: eframe::AppCreator<'static>) -> Result<(), String> {
    eframe::run_native("firebreak", backend.options(native_options()), app)
        .map_err(|e| e.to_string())
}

pub fn run_live(db_path: PathBuf) -> anyhow::Result<()> {
    open_window(renderer::order(), launch, move |cc| {
        cc.egui_ctx.set_pixels_per_point(render_scale());
        t::apply_style(&cc.egui_ctx);
        Box::new(App::new_live(db_path, cc.egui_ctx.clone()))
    })
}

pub fn run_preview(
    rows: Vec<RuleRow>,
    ctx_info: AuditContext,
    unmatched: Vec<UnmatchedRow>,
    listeners: Vec<Listener>,
) -> anyhow::Result<()> {
    open_window(renderer::order(), launch, move |cc| {
        cc.egui_ctx.set_pixels_per_point(render_scale());
        t::apply_style(&cc.egui_ctx);
        Box::new(App::new_ready(rows, ctx_info, unmatched, listeners))
    })
}

/// Open a window on a bundle collected elsewhere. Read-only — see
/// [`App::read_only`] for why that is not merely a nicety.
pub fn run_review(result: crate::pipeline::AnalysisResult, source: String) -> anyhow::Result<()> {
    open_window(renderer::order(), launch, move |cc| {
        cc.egui_ctx.set_pixels_per_point(render_scale());
        t::apply_style(&cc.egui_ctx);
        let mut app = App::new_ready(result.rows, result.ctx, result.unmatched, result.listeners);
        app.review_source = Some(source);
        // FIREBREAK_PREVIEW_STATE=modal|profiles would otherwise open it
        app.confirm_open = false;
        Box::new(app)
    })
}

/// Show `message` in a small window of its own: the one place a refusal
/// can be seen when Firebreak was launched without a terminal (#68). It
/// opens through [`open_window`] like every other window, so it gets the
/// same renderer fallback and console hand-off.
#[cfg(not(windows))]
pub fn run_notice(message: String) -> anyhow::Result<()> {
    let notice_launch = |backend: renderer::Backend, app: eframe::AppCreator<'static>| {
        let s = render_scale();
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size(Vec2::new(480.0, 180.0) * s)
                .with_resizable(true)
                .with_icon(std::sync::Arc::new(app_icon()))
                .with_title("Firebreak"),
            ..Default::default()
        };
        eframe::run_native("firebreak", backend.options(options), app).map_err(|e| e.to_string())
    };
    open_window(renderer::order(), notice_launch, move |cc| {
        cc.egui_ctx.set_pixels_per_point(render_scale());
        t::apply_style(&cc.egui_ctx);
        Box::new(NoticeApp { message })
    })
}

#[cfg(not(windows))]
struct NoticeApp {
    message: String,
}

#[cfg(not(windows))]
impl eframe::App for NoticeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        paint::notice(ctx, &self.message);
    }
}

// ---- platform apply seam ----
//
// Windows toggles a flag on a rule through Set-NetFirewallRule. Linux has no
// such flag on two of its three backends, so the same button runs a
// different operation with a different blast radius — see
// `linux::apply::Reversibility` and the warning the confirm dialog shows.

/// Snapshot the whole firewall policy before anything is changed.
#[cfg(not(target_os = "linux"))]
fn platform_backup(
    rules: &[RuleInfo],
    _db_path: Option<&std::path::Path>,
) -> anyhow::Result<PathBuf> {
    firewall_rules::backup_policy(rules)
}

#[cfg(target_os = "linux")]
fn platform_backup(
    _rules: &[RuleInfo],
    db_path: Option<&std::path::Path>,
) -> anyhow::Result<PathBuf> {
    let backend = crate::linux::detect()?
        .ok_or_else(|| anyhow::anyhow!("no supported Linux firewall backend is active"))?;
    let db_path = db_path.ok_or_else(|| anyhow::anyhow!("preview mode — nothing to back up"))?;
    crate::linux::apply::backup(backend, db_path)
}

#[cfg(not(target_os = "linux"))]
fn platform_apply(change: &PlannedChange) -> anyhow::Result<()> {
    match &change.kind {
        ChangeKind::Disable => firewall_rules::set_rule_enabled(&change.name, false),
        ChangeKind::Enable => firewall_rules::set_rule_enabled(&change.name, true),
        ChangeKind::Profiles { arg, .. } => firewall_rules::set_rule_profiles(&change.name, arg),
    }
}

#[cfg(target_os = "linux")]
fn platform_apply(change: &PlannedChange) -> anyhow::Result<()> {
    let backend = crate::linux::detect()?
        .ok_or_else(|| anyhow::anyhow!("no supported Linux firewall backend is active"))?;
    match &change.kind {
        ChangeKind::Disable => crate::linux::apply::disable(backend, &change.name),
        // Only rules that exist are listed, and every one of them is live, so
        // there is nothing to re-enable. Recreating a deleted rule would mean
        // inventing its definition, which Firebreak will not do.
        ChangeKind::Enable => Err(anyhow::anyhow!(
            "re-enabling is not available on {}: a rule that was switched off here was removed, \
             so restore it from the backup instead",
            backend.label()
        )),
        ChangeKind::Profiles { arg, .. } => {
            let zones: Vec<String> = arg
                .split(',')
                .map(str::trim)
                .filter(|z| !z.is_empty() && *z != "Any")
                .map(str::to_string)
                .collect();
            crate::linux::apply::set_scopes(backend, &change.name, &zones)
        }
    }
}

// small helpers shared with the paint module

/// Colours and short label for a scope chip.
///
/// The three Windows profiles have fixed abbreviations and colours. Anything
/// else is a backend-supplied scope — a firewalld zone — and gets the neutral
/// chip with its *own* name. It must not fall back to the "ANY" chip: ANY
/// means "every scope", so labelling a single zone that way tells the reader
/// the opposite of the truth.
pub(crate) fn profile_chip(tag: &str) -> (String, Color32, Color32, Color32) {
    let owned = |(l, a, b, c): (&'static str, Color32, Color32, Color32)| (l.to_string(), a, b, c);
    match tag {
        "Domain" => owned(t::CHIP_DOM()),
        "Private" => owned(t::CHIP_PRV()),
        "Public" => owned(t::CHIP_PUB()),
        "Any" => owned(t::CHIP_ANY()),
        // A zone name is the user's own word for something, so it is shown
        // as they wrote it: uppercasing and clipping it produced chips like
        // "FEDORAWOR…", which names nothing. The chip grows to fit and the
        // column clips at its own edge like every other cell.
        zone => {
            let (_, fg, bg, border) = t::CHIP_ANY();
            (zone.to_string(), fg, bg, border)
        }
    }
}

pub(crate) use helpers::*;
mod helpers {
    use super::*;

    /// Draw text clipped to a cell, left-aligned, vertically centered.
    pub fn cell_text(
        painter: &egui::Painter,
        rect: Rect,
        text: &str,
        font: egui::FontId,
        color: Color32,
        left_pad: f32,
    ) {
        let clip = painter.with_clip_rect(rect);
        clip.text(
            egui::pos2(rect.left() + left_pad, rect.center().y),
            Align2::LEFT_CENTER,
            text,
            font,
            color,
        );
    }

    pub fn stroke_bottom(painter: &egui::Painter, rect: Rect, color: Color32) {
        painter.hline(
            rect.x_range(),
            rect.bottom() - 0.5,
            Stroke::new(1.0_f32, color),
        );
    }

    /// Clickable profile chip. `kept` = still in the rule's target scope;
    /// when false the chip is faded and struck through (pending removal).
    /// `clip` is the cell the chip belongs to: a zone chip carries the zone's
    /// full name and so has no fixed width, and must not paint or take clicks
    /// over the column beside it.
    /// Returns (width, click response if editable).
    pub fn interactive_chip(
        ui: &mut egui::Ui,
        top_left: egui::Pos2,
        clip: Rect,
        tag: &str,
        kept: bool,
        editable: bool,
        id_src: (usize, u8),
    ) -> (f32, Option<egui::Response>) {
        let (short, fg, bg, border) = profile_chip(tag);
        let font = t::semibold(9.5);
        let (fg, bg, border) = if kept {
            (fg, bg, border)
        } else {
            (
                t::DISABLED(),
                egui::Color32::from_rgb(0xF2, 0xF3, 0xF5),
                t::HAIRLINE_TEXT(),
            )
        };
        let painter = ui.painter().with_clip_rect(clip.intersect(ui.clip_rect()));
        let galley = painter.layout_no_wrap(short.to_string(), font.clone(), fg);
        let w = galley.size().x + 10.0;
        let h = 15.0;
        let r = Rect::from_min_size(top_left, Vec2::new(w, h));
        painter.rect(r, 0.0, bg, Stroke::new(1.0_f32, border));
        painter.galley(
            egui::pos2(r.left() + 5.0, r.center().y - galley.size().y / 2.0),
            galley,
            fg,
        );
        if !kept {
            // strike-through
            painter.hline(
                r.left() + 3.0..=r.right() - 3.0,
                r.center().y,
                Stroke::new(1.0_f32, t::DISABLED()),
            );
        }
        let hit = r.intersect(clip);
        let resp = if editable && hit.width() > 0.0 {
            let re = ui.interact(
                hit,
                ui.id().with(("prof", id_src.0, id_src.1)),
                egui::Sense::click(),
            );
            if re.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                painter.rect_stroke(r, 0.0, Stroke::new(1.0_f32, t::ACCENT()));
            }
            Some(re)
        } else {
            None
        };
        (w + 3.0, resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scratch DB directory, removed on drop.
    struct TempDb {
        dir: PathBuf,
    }

    impl TempDb {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "firebreak-ui-test-{}-{}",
                tag,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            TempDb { dir }
        }
        fn path(&self) -> PathBuf {
            self.dir.join("t.db")
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn review_label(r: &ReviewState) -> String {
        match r {
            ReviewState::No => "No".to_string(),
            ReviewState::Stale(at) => format!("Stale({at})"),
            ReviewState::Yes(at) => format!("Yes({at})"),
        }
    }

    fn unreviewed_row(name: &str) -> RuleRow {
        let rule: RuleInfo = serde_json::from_str(&format!(
            r#"{{"Name":"{name}","DisplayName":"{name}","Enabled":"True","Direction":"Inbound",
                "Action":"Allow","Profile":"Private","Protocol":"TCP","LocalPort":"22"}}"#
        ))
        .unwrap();
        RuleRow {
            target_enabled: rule.is_enabled(),
            target_scopes: crate::model::ScopeSet::from_rule(&rule, &crate::model::vocabulary()),
            rule,
            hits: Hits::Measured(None),
            flags: Vec::new(),
            seen_apps: Vec::new(),
            listening: Vec::new(),
            reviewed: ReviewState::No,
        }
    }

    /// The write is on a worker now, so a test has to wait for it the way
    /// the frame loop does. Bounded so a hang fails rather than blocks.
    fn settle(app: &mut App) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !app.review_pending.is_empty() {
            app.poll_reviews();
            if std::time::Instant::now() > deadline {
                panic!("the reviewed write never reported back");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// A reviewed mark is a security attestation, so it may only appear in
    /// the UI once it has actually been persisted.
    ///
    /// Contract — issue #6: the write's Result was discarded and the row was
    /// marked regardless, so the mark silently reverted on the next refresh.
    #[test]
    fn a_failed_write_leaves_the_row_unmarked_and_says_so() {
        let db = TempDb::new("toggle-reviewed-busy");

        // The failure mode the issue names: ingest holds one BEGIN IMMEDIATE
        // across the whole loop, so a second writer cannot get the lock.
        let ingest = crate::store::Store::open(&db.path()).expect("open ingest connection");
        ingest.begin().expect("hold the ingest write transaction");

        // Fixture check: the lock really is held. Probed with the busy
        // timeout disabled, since rusqlite otherwise waits.
        let probe = rusqlite::Connection::open(db.path()).expect("open probe connection");
        probe
            .busy_timeout(std::time::Duration::ZERO)
            .expect("disable probe busy timeout");
        assert!(
            probe.execute_batch("BEGIN IMMEDIATE").is_err(),
            "fixture must hold the write lock"
        );
        drop(probe);

        let mut app = App::base(Some(db.path()));
        app.rows.push(unreviewed_row("Rule-A"));

        app.toggle_reviewed(0);
        settle(&mut app);

        assert!(
            matches!(app.rows[0].reviewed, ReviewState::No),
            "a failed write must leave the row unreviewed, but it shows {}",
            review_label(&app.rows[0].reviewed)
        );
        assert!(
            !app.status.is_empty(),
            "a failed reviewed write must be surfaced to the user"
        );

        ingest.rollback().expect("release the ingest transaction");
    }

    /// The other way persistence fails: the connection is never obtained.
    #[test]
    fn a_store_that_cannot_be_opened_leaves_the_row_unmarked() {
        let db = TempDb::new("toggle-reviewed-open-fails");
        std::fs::create_dir_all(&db.dir).expect("create scratch dir");
        // a plain file where the DB's parent directory would have to be
        let blocker = db.dir.join("not-a-directory");
        std::fs::write(&blocker, b"occupying the db's parent name").expect("create blocker");
        let db_path = blocker.join("firebreak.db");
        assert!(
            crate::store::Store::open(&db_path).is_err(),
            "fixture must make Store::open fail"
        );

        let mut app = App::base(Some(db_path));
        app.rows.push(unreviewed_row("Rule-A"));
        app.toggle_reviewed(0);
        settle(&mut app);

        assert!(matches!(app.rows[0].reviewed, ReviewState::No));
        assert!(!app.status.is_empty());
    }

    /// Status reports the latest action, not a log: a retry that persists
    /// must stop the superseded failure being reported.
    #[test]
    fn a_successful_retry_clears_the_old_failure() {
        let db = TempDb::new("toggle-reviewed-retry");
        let ingest = crate::store::Store::open(&db.path()).expect("open ingest connection");
        ingest.begin().expect("hold the write transaction");

        let mut app = App::base(Some(db.path()));
        app.rows.push(unreviewed_row("Rule-A"));
        app.toggle_reviewed(0);
        settle(&mut app);
        assert!(!app.status.is_empty(), "fixture: the first toggle failed");

        ingest.rollback().expect("release the transaction");
        app.toggle_reviewed(0);
        settle(&mut app);

        assert!(
            matches!(app.rows[0].reviewed, ReviewState::Yes(_)),
            "the retry persisted, so the row must now be marked"
        );
        assert!(
            app.status.is_empty(),
            "a superseded failure must not still be reported: {}",
            app.status
        );
    }

    /// The table can be rebuilt between the click and the write landing —
    /// the auto-refresh does exactly that. The mark must follow the rule it
    /// was made against, not whatever row now sits at that index.
    #[test]
    fn a_mark_follows_its_rule_when_the_table_is_rebuilt_underneath() {
        let db = TempDb::new("toggle-reviewed-rebuild");
        let mut app = App::base(Some(db.path()));
        app.rows.push(unreviewed_row("Rule-A"));

        app.toggle_reviewed(0);
        // the refresh lands first, reordering the table
        app.rows = vec![unreviewed_row("Rule-B"), unreviewed_row("Rule-A")];
        settle(&mut app);

        assert!(
            matches!(app.rows[1].reviewed, ReviewState::Yes(_)),
            "Rule-A was the one attested to"
        );
        assert!(
            matches!(app.rows[0].reviewed, ReviewState::No),
            "Rule-B must not inherit a mark meant for another rule"
        );
    }

    /// The repeating refresh replaces every row, so anything the user is
    /// part-way through must hold it off. Each case below is a way real work
    /// would otherwise vanish between one tick and the next.
    #[test]
    fn auto_refresh_waits_for_the_user_to_finish() {
        let idle = || auto_refresh_ok(Phase::Ready, false, false, false, false, 0);
        assert!(idle(), "an idle, settled window is exactly when to refresh");

        // a staged disable is unsaved work; absorbing new rows discards it
        assert!(!auto_refresh_ok(
            Phase::Ready,
            false,
            false,
            false,
            false,
            1
        ));
        // drawer open: absorb clears the selection and it would shut
        assert!(!auto_refresh_ok(Phase::Ready, false, false, true, false, 0));
        // a menu closes the moment the table under it is rebuilt
        assert!(!auto_refresh_ok(Phase::Ready, false, false, false, true, 0));
        // never two reads at once, and never over an apply in flight
        assert!(!auto_refresh_ok(Phase::Ready, true, false, false, false, 0));
        assert!(!auto_refresh_ok(Phase::Ready, false, true, false, false, 0));
        // and not before the first read has landed
        assert!(!auto_refresh_ok(
            Phase::Loading,
            false,
            false,
            false,
            false,
            0
        ));
        assert!(!auto_refresh_ok(
            Phase::NeedsEnable,
            false,
            false,
            false,
            false,
            0
        ));
    }

    // #52: the window fits a small monitor on first open.

    /// Real desktops' work areas on a 1024x768 monitor, written out from the
    /// panels themselves rather than derived from [`WINDOW_RESERVE`] — a test
    /// that budgets with the constant under test cannot catch the constant
    /// being wrong.
    fn work_areas_1024x768() -> [(&'static str, Rect); 3] {
        [
            // Ubuntu: 72px dock down the left, 32px top bar
            (
                "ubuntu",
                Rect::from_min_max(egui::pos2(72.0, 32.0), egui::pos2(1024.0, 768.0)),
            ),
            // stock GNOME: top bar only
            (
                "gnome",
                Rect::from_min_max(egui::pos2(0.0, 32.0), egui::pos2(1024.0, 768.0)),
            ),
            // Windows: 48px taskbar along the bottom
            (
                "windows",
                Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1024.0, 720.0)),
            ),
        ]
    }

    /// #52: at 1024x768 the whole window, title bar included, must be on
    /// screen — inside each desktop's work area, not merely the monitor.
    #[test]
    fn fit_window_keeps_the_window_inside_1024x768() {
        let fit = fit_window(Vec2::new(1024.0, 768.0)).expect("1460x900 does not fit 1024x768");
        let window = Rect::from_min_size(fit.pos, fit.size);
        for (desktop, area) in work_areas_1024x768() {
            assert!(area.contains_rect(window), "{desktop}: {window:?} {fit:?}");
        }
        assert!(
            fit.min.x <= fit.size.x && fit.min.y <= fit.size.y,
            "{fit:?}"
        );
    }

    /// A monitor the window fits is left to the OS: no command at all.
    #[test]
    fn fit_window_leaves_a_large_monitor_alone() {
        assert_eq!(fit_window(Vec2::new(1920.0, 1080.0)), None);
        assert_eq!(fit_window(Vec2::new(2560.0, 1440.0)), None);
    }

    #[test]
    fn fit_window_min_never_exceeds_size() {
        for (w, h) in [
            (800.0, 600.0),
            (1024.0, 768.0),
            (1280.0, 720.0),
            (1366.0, 768.0),
        ] {
            let monitor = Vec2::new(w, h);
            let fit = fit_window(monitor).expect("too small for 1460x900");
            assert!(
                fit.min.x <= fit.size.x && fit.min.y <= fit.size.y,
                "{fit:?}"
            );
            // the largest panel on each side: the Ubuntu dock left, the GNOME
            // top bar above, the Windows taskbar below
            let window = Rect::from_min_size(fit.pos, fit.size);
            let area = Rect::from_min_max(egui::pos2(72.0, 32.0), egui::pos2(w, h - 48.0));
            assert!(area.contains_rect(window), "{w}x{h}: {fit:?}");
        }
    }

    /// Runs one frame of [`App::fit_to_monitor`] against a monitor of the
    /// given size and returns the commands it sent.
    fn fit_commands(app: &mut App, monitor: Option<Vec2>) -> Vec<egui::ViewportCommand> {
        let ctx = egui::Context::default();
        let mut raw = egui::RawInput::default();
        raw.viewports.insert(
            egui::ViewportId::ROOT,
            egui::ViewportInfo {
                monitor_size: monitor,
                ..Default::default()
            },
        );
        let out = ctx.run(raw, |ctx| app.fit_to_monitor(ctx));
        out.viewport_output
            .get(&egui::ViewportId::ROOT)
            .map(|v| v.commands.clone())
            .unwrap_or_default()
    }

    /// The wiring: a small monitor gets the fitted geometry, once.
    #[test]
    fn fit_to_monitor_resizes_a_window_too_big_for_1024x768_once() {
        let mut app = App::base(None);
        // no monitor reported yet: wait, and do not spend the one attempt
        assert!(fit_commands(&mut app, None).is_empty());
        let monitor = Vec2::new(1024.0, 768.0);
        let fit = fit_window(monitor).unwrap();
        assert_eq!(
            fit_commands(&mut app, Some(monitor)),
            [
                egui::ViewportCommand::MinInnerSize(fit.min),
                egui::ViewportCommand::InnerSize(fit.size),
                egui::ViewportCommand::OuterPosition(fit.pos),
            ]
        );
        // after that the size is the user's
        assert!(fit_commands(&mut app, Some(monitor)).is_empty());
    }

    #[test]
    fn fit_to_monitor_sends_nothing_on_a_large_monitor() {
        let mut app = App::base(None);
        assert!(fit_commands(&mut app, Some(Vec2::new(1920.0, 1080.0))).is_empty());
    }
}
