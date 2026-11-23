//! Issue #27: Measure SQLite growth, table row counts, leftover `overview` rows,
//! local retrieval timing (`OVER + ARTICLE` vs gossip notify + pull), and expired
//! message-ID re-injection (`CHECK` / `IHAVE` / `POST`) on an isolated local
//! chatty-bot `renews` fixture anchored on `brittonr/renews` `0b147817`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;

pub const RENEWS_SQLITE_GC_SCHEMA_V1: &str = "systems-lab.renews-sqlite-gc.v1";
pub const RENEWS_STORAGE_REV: &str = "0b1478173d7732d8dbf17944bd23f5c1bfe1ecae";

/// Hard guard ensuring this fixture NEVER targets `slime.onix.computer` or any
/// production or slime-named database.
pub fn validate_local_renews_target(
    endpoint: &str,
    db_label: &str,
    explicitly_enabled: bool,
) -> Result<(), String> {
    if endpoint.trim().is_empty() || db_label.trim().is_empty() {
        return Err("endpoint and db_label must be non-empty for local renews fixture".into());
    }
    let lower_ep = endpoint.to_ascii_lowercase();
    let lower_db = db_label.to_ascii_lowercase();
    if lower_ep.contains("slime")
        || lower_db.contains("slime")
        || lower_ep.contains("production")
        || lower_db.contains("production")
        || (!lower_ep.starts_with("127.0.0.1")
            && !lower_ep.starts_with("localhost")
            && !lower_ep.starts_with("local-fixture://"))
    {
        return Err(format!(
            "refused target ({endpoint}, {db_label}): issue #27 must run strictly on a local isolated renews fixture, never slime or production DB"
        ));
    }
    if !explicitly_enabled {
        return Err("fixture stays default-off unless explicitly enabled for a run".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionMode {
    /// Models `brittonr/renews` @ `0b147817`: purges `group_articles` & orphan
    /// `messages`, does NOT delete `overview` rows, and retains NO expired ID history.
    PreFixBaseline0b147817,
    /// Models companion `brittonr/renews#2` post-fix contract: purges matching
    /// `overview` rows and keeps `expired_message_id_history` rejecting re-injection.
    PostFixGcContract,
    /// Negative control: claims post-fix GC mode but leaks overview rows & accepts re-injection.
    NegativeControlBrokenPostFix,
}

impl RetentionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreFixBaseline0b147817 => "pre_fix_baseline_0b147817",
            Self::PostFixGcContract => "post_fix_gc_contract",
            Self::NegativeControlBrokenPostFix => "negative_control_broken_post_fix",
        }
    }

    pub fn expects_fix_landed(self) -> bool {
        matches!(
            self,
            Self::PostFixGcContract | Self::NegativeControlBrokenPostFix
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckVerdict {
    BaselineObservation,
    Passed,
    FailedCheck,
}

impl CheckVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BaselineObservation => "baseline_observation",
            Self::Passed => "passed",
            Self::FailedCheck => "failed_check",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageSnapshot {
    pub stage: String,
    pub messages_rows: usize,
    pub group_articles_rows: usize,
    pub overview_rows: usize,
    pub expired_history_rows: usize,
    pub leftover_overview_rows: usize,
    /// Deterministic modeled byte size of the SQLite database tables (not a physical file stat).
    pub synthetic_model_bytes: u64,
    pub physical_sqlite_file_bytes: EvidenceValue<u64>,
}

impl StorageSnapshot {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("stage", JsonValue::str(&self.stage)),
            ("messages_rows", JsonValue::UInt(self.messages_rows as u64)),
            (
                "group_articles_rows",
                JsonValue::UInt(self.group_articles_rows as u64),
            ),
            ("overview_rows", JsonValue::UInt(self.overview_rows as u64)),
            (
                "expired_history_rows",
                JsonValue::UInt(self.expired_history_rows as u64),
            ),
            (
                "leftover_overview_rows",
                JsonValue::UInt(self.leftover_overview_rows as u64),
            ),
            (
                "synthetic_model_bytes",
                JsonValue::UInt(self.synthetic_model_bytes),
            ),
            (
                "physical_sqlite_file_bytes",
                self.physical_sqlite_file_bytes.to_json(),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReinjectionCommand {
    Check,
    Ihave,
    Post,
}

impl ReinjectionCommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Check => "CHECK",
            Self::Ihave => "IHAVE",
            Self::Post => "POST",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReinjectionProbeResult {
    pub command: ReinjectionCommand,
    pub message_id: String,
    pub body_stored_again: bool,
    pub verdict: CheckVerdict,
}

impl ReinjectionProbeResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("command", JsonValue::str(self.command.as_str())),
            ("message_id", JsonValue::str(&self.message_id)),
            ("body_stored_again", JsonValue::Bool(self.body_stored_again)),
            ("verdict", JsonValue::str(self.verdict.as_str())),
        ])
    }
}

struct SimulatedSqliteStore {
    mode: RetentionMode,
    messages: BTreeMap<String, (u64, u64)>, // message_id -> (body_bytes, posted_tick)
    group_articles: BTreeMap<u64, String>,  // article_num -> message_id
    overview: BTreeMap<u64, (String, u64)>, // article_num -> (message_id, overview_bytes)
    expired_history: BTreeSet<String>,
    next_article_num: u64,
}

impl SimulatedSqliteStore {
    fn new(mode: RetentionMode) -> Self {
        Self {
            mode,
            messages: BTreeMap::new(),
            group_articles: BTreeMap::new(),
            overview: BTreeMap::new(),
            expired_history: BTreeSet::new(),
            next_article_num: 1,
        }
    }

    fn post_article(&mut self, msg_id: &str, body_bytes: u64, tick: u64) -> bool {
        if self.messages.contains_key(msg_id) {
            return false;
        }
        if self.mode == RetentionMode::PostFixGcContract && self.expired_history.contains(msg_id) {
            return false;
        }
        let num = self.next_article_num;
        self.next_article_num += 1;
        self.messages.insert(msg_id.to_string(), (body_bytes, tick));
        self.group_articles.insert(num, msg_id.to_string());
        self.overview.insert(num, (msg_id.to_string(), 240));
        true
    }

    fn purge_older_than(&mut self, cutoff_tick: u64) {
        let to_purge_nums: Vec<(u64, String)> = self
            .group_articles
            .iter()
            .filter_map(|(&num, mid)| {
                self.messages
                    .get(mid)
                    .filter(|&&(_, posted)| posted < cutoff_tick)
                    .map(|_| (num, mid.clone()))
            })
            .collect();

        for (num, mid) in &to_purge_nums {
            self.group_articles.remove(num);
            if self.mode == RetentionMode::PostFixGcContract {
                self.overview.remove(num);
            }
            // Orphan message check: remove message if no group_articles still point to it
            if !self.group_articles.values().any(|m| m == mid) {
                self.messages.remove(mid);
                if self.mode == RetentionMode::PostFixGcContract {
                    self.expired_history.insert(mid.clone());
                }
            }
        }
    }

    fn cancel_article(&mut self, msg_id: &str) {
        let nums: Vec<u64> = self
            .group_articles
            .iter()
            .filter_map(|(&n, m)| (m == msg_id).then_some(n))
            .collect();
        for num in nums {
            self.group_articles.remove(&num);
            if self.mode == RetentionMode::PostFixGcContract {
                self.overview.remove(&num);
            }
        }
        if self.messages.remove(msg_id).is_some() && self.mode == RetentionMode::PostFixGcContract {
            self.expired_history.insert(msg_id.to_string());
        }
    }

    fn leftover_overview_count(&self) -> usize {
        self.overview
            .iter()
            .filter(|(num, (mid, _))| {
                !self.group_articles.contains_key(num) || !self.messages.contains_key(mid)
            })
            .count()
    }

    fn snapshot(&self, stage: &str) -> StorageSnapshot {
        let base_schema = 16_384u64;
        let msg_bytes: u64 = self.messages.values().map(|(b, _)| b + 64).sum();
        let ga_bytes = (self.group_articles.len() as u64) * 96;
        let ov_bytes: u64 = self.overview.values().map(|(_, b)| *b).sum();
        let hist_bytes = (self.expired_history.len() as u64) * 48;
        StorageSnapshot {
            stage: stage.into(),
            messages_rows: self.messages.len(),
            group_articles_rows: self.group_articles.len(),
            overview_rows: self.overview.len(),
            expired_history_rows: self.expired_history.len(),
            leftover_overview_rows: self.leftover_overview_count(),
            synthetic_model_bytes: base_schema + msg_bytes + ga_bytes + ov_bytes + hist_bytes,
            physical_sqlite_file_bytes: EvidenceValue::Unsupported {
                reason: "physical SQLite file size requires live local renews SQLite run".into(),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionRunReport {
    pub mode: RetentionMode,
    pub posts_submitted: usize,
    pub snapshots: Vec<StorageSnapshot>,
    pub final_leftover_overview_rows: usize,
    pub leftover_overview_verdict: CheckVerdict,
    pub reinjection_probes: Vec<ReinjectionProbeResult>,
}

impl RetentionRunReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("mode", JsonValue::str(self.mode.as_str())),
            (
                "posts_submitted",
                JsonValue::UInt(self.posts_submitted as u64),
            ),
            (
                "snapshots",
                JsonValue::Array(
                    self.snapshots
                        .iter()
                        .map(StorageSnapshot::to_json)
                        .collect(),
                ),
            ),
            (
                "final_leftover_overview_rows",
                JsonValue::UInt(self.final_leftover_overview_rows as u64),
            ),
            (
                "leftover_overview_verdict",
                JsonValue::str(self.leftover_overview_verdict.as_str()),
            ),
            (
                "reinjection_probes",
                JsonValue::Array(
                    self.reinjection_probes
                        .iter()
                        .map(ReinjectionProbeResult::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Simulates `N = 60` chatty-bot posts across 3 bursts with 2 purge/expire cycles
/// and 1 explicit cancel, then checks leftover `overview` rows and expired ID
/// re-injection via `CHECK`, `IHAVE`, and `POST`.
pub fn simulate_renews_storage_fixture(mode: RetentionMode) -> RetentionRunReport {
    let mut store = SimulatedSqliteStore::new(mode);
    let mut snapshots = Vec::new();
    let total_posts = 60usize;

    // Burst 1: 20 posts at ticks 1..=20
    for i in 1..=20u64 {
        store.post_article(&format!("<chatty-{i:03}@local.fixture>"), 1_024, i);
    }
    snapshots.push(store.snapshot("after_burst_1_20_posts"));

    // Burst 2: 20 posts at ticks 21..=40
    for i in 21..=40u64 {
        store.post_article(&format!("<chatty-{i:03}@local.fixture>"), 1_024, i);
    }
    snapshots.push(store.snapshot("after_burst_2_40_posts"));

    // Purge cycle 1: expire posts older than tick 21 (20 posts)
    store.purge_older_than(21);
    snapshots.push(store.snapshot("after_purge_cycle_1"));

    // Burst 3: 20 posts at ticks 41..=60 + cancel 1 live article
    for i in 41..=60u64 {
        store.post_article(&format!("<chatty-{i:03}@local.fixture>"), 1_024, i);
    }
    store.cancel_article("<chatty-045@local.fixture>");
    snapshots.push(store.snapshot("after_burst_3_60_posts_and_cancel"));

    // Purge cycle 2: expire posts older than tick 41 (another 20 posts)
    store.purge_older_than(41);
    let final_snap = store.snapshot("after_purge_cycle_2");
    let final_leftover = final_snap.leftover_overview_rows;
    snapshots.push(final_snap);

    let leftover_overview_verdict = if final_leftover == 0 {
        CheckVerdict::Passed
    } else if mode.expects_fix_landed() {
        CheckVerdict::FailedCheck
    } else {
        CheckVerdict::BaselineObservation
    };

    // Offer expired message-IDs via CHECK, IHAVE, and POST
    let expired_probes = [
        (ReinjectionCommand::Check, "<chatty-005@local.fixture>"),
        (ReinjectionCommand::Ihave, "<chatty-010@local.fixture>"),
        (ReinjectionCommand::Post, "<chatty-025@local.fixture>"),
    ];
    let mut reinjection_probes = Vec::new();
    for (cmd, mid) in expired_probes {
        let stored_again = store.post_article(mid, 1_024, 99);
        let verdict = if !stored_again {
            CheckVerdict::Passed
        } else if mode.expects_fix_landed() {
            CheckVerdict::FailedCheck
        } else {
            CheckVerdict::BaselineObservation
        };
        reinjection_probes.push(ReinjectionProbeResult {
            command: cmd,
            message_id: mid.into(),
            body_stored_again: stored_again,
            verdict,
        });
    }

    RetentionRunReport {
        mode,
        posts_submitted: total_posts,
        snapshots,
        final_leftover_overview_rows: final_leftover,
        leftover_overview_verdict,
        reinjection_probes,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRetrievalComparison {
    pub article_batch_size: usize,
    pub over_plus_article_round_trips: u64,
    pub over_plus_article_logical_ticks: u64,
    pub gossip_notify_plus_pull_round_trips: u64,
    pub gossip_notify_plus_pull_logical_ticks: u64,
    pub wall_clock_retrieval_ms: EvidenceValue<u64>,
}

impl LocalRetrievalComparison {
    pub fn evaluate(article_batch_size: usize) -> Self {
        let n = article_batch_size as u64;
        // OVER (1 round trip) + N ARTICLE pulls
        let over_rt = 1 + n;
        let over_ticks = 2 + n * 2;
        // Gossip notify delivers message-ids eagerly (0 overview scan), then N targeted pulls
        let gossip_rt = n;
        let gossip_ticks = 1 + n * 2;
        Self {
            article_batch_size,
            over_plus_article_round_trips: over_rt,
            over_plus_article_logical_ticks: over_ticks,
            gossip_notify_plus_pull_round_trips: gossip_rt,
            gossip_notify_plus_pull_logical_ticks: gossip_ticks,
            wall_clock_retrieval_ms: EvidenceValue::Unsupported {
                reason: "wall-clock local retrieval timing requires live local renews process"
                    .into(),
            },
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "article_batch_size",
                JsonValue::UInt(self.article_batch_size as u64),
            ),
            (
                "over_plus_article_round_trips",
                JsonValue::UInt(self.over_plus_article_round_trips),
            ),
            (
                "over_plus_article_logical_ticks",
                JsonValue::UInt(self.over_plus_article_logical_ticks),
            ),
            (
                "gossip_notify_plus_pull_round_trips",
                JsonValue::UInt(self.gossip_notify_plus_pull_round_trips),
            ),
            (
                "gossip_notify_plus_pull_logical_ticks",
                JsonValue::UInt(self.gossip_notify_plus_pull_logical_ticks),
            ),
            (
                "wall_clock_retrieval_ms",
                self.wall_clock_retrieval_ms.to_json(),
            ),
            (
                "scope_note",
                JsonValue::str(
                    "Local retrieval path timing comparison only; not a re-run of systems-lab#26.",
                ),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewsSqliteGcSuiteReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_runtime_status: EvidenceClass,
    pub fixture_endpoint: String,
    pub fixture_db_label: String,
    pub production_slime_guard_rejected: bool,
    pub pre_fix_baseline: RetentionRunReport,
    pub post_fix_gc_contract: RetentionRunReport,
    pub negative_control_broken_post_fix: RetentionRunReport,
    pub local_retrieval_comparison: LocalRetrievalComparison,
}

impl RenewsSqliteGcSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_runtime_status",
                JsonValue::str(self.external_runtime_status.as_str()),
            ),
            (
                "pinned_references",
                JsonValue::object([
                    ("renews_repo", JsonValue::str("brittonr/renews")),
                    ("renews_rev", JsonValue::str(RENEWS_STORAGE_REV)),
                    ("renews_gc_issue", JsonValue::str("brittonr/renews#2")),
                    (
                        "systems_lab_26_cross_link",
                        JsonValue::str("OnixResearch/systems-lab#26"),
                    ),
                    ("modifies_issue_26_acceptance", JsonValue::Bool(false)),
                    (
                        "implements_server_gc_in_systems_lab",
                        JsonValue::Bool(false),
                    ),
                ]),
            ),
            ("fixture_endpoint", JsonValue::str(&self.fixture_endpoint)),
            ("fixture_db_label", JsonValue::str(&self.fixture_db_label)),
            ("default_off_unless_enabled", JsonValue::Bool(true)),
            (
                "production_slime_guard_rejected",
                JsonValue::Bool(self.production_slime_guard_rejected),
            ),
            ("pre_fix_baseline", self.pre_fix_baseline.to_json()),
            ("post_fix_gc_contract", self.post_fix_gc_contract.to_json()),
            (
                "negative_control_broken_post_fix",
                self.negative_control_broken_post_fix.to_json(),
            ),
            (
                "local_retrieval_comparison",
                self.local_retrieval_comparison.to_json(),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        writeln!(
            md,
            "# Issue #27: Local Chatty-Bot `renews` SQLite Growth, Leftover Overview & Expired-ID Re-Injection\n\n\
             - **Evidence class**: `{}` (live local `renews` SQLite process: `{}`)\n\
             - **Pinned `brittonr/renews`**: `{}` (companion GC fix: `brittonr/renews#2`; cross-link: `systems-lab#26` unchanged)\n\
             - **Local target guard**: endpoint `{}` (`{}`); `slime.onix.computer` / production DB rejected: `{}`\n\n\
             ## Before-Fix vs After-Fix Retention Comparison (`N = 60` Posts + 2 Purge Cycles + 1 Cancel)\n\n\
             | Mode | Final Messages | Final Overview | Leftover Overview | Leftover Verdict | Re-Injection Stored (CHECK/IHAVE/POST) |\n\
             | --- | --- | --- | --- | --- | --- |",
            self.evidence_class.as_str(),
            self.external_runtime_status.as_str(),
            RENEWS_STORAGE_REV,
            self.fixture_endpoint,
            self.fixture_db_label,
            self.production_slime_guard_rejected,
        )
        .expect("md write");
        for r in [
            &self.pre_fix_baseline,
            &self.post_fix_gc_contract,
            &self.negative_control_broken_post_fix,
        ] {
            let last = r.snapshots.last().expect("at least one snapshot");
            let reinj = r
                .reinjection_probes
                .iter()
                .map(|p| format!("{}:{}", p.command.as_str(), p.body_stored_again))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                md,
                "| `{}` | {} | {} | {} | `{}` | {} |",
                r.mode.as_str(),
                last.messages_rows,
                last.overview_rows,
                r.final_leftover_overview_rows,
                r.leftover_overview_verdict.as_str(),
                reinj,
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Local Retrieval Comparison (`{} articles`)\n\n\
             - `OVER + ARTICLE`: {} round-trips, {} logical ticks\n\
             - `Gossip notify + pull`: {} round-trips, {} logical ticks\n\
             - Physical wall-clock retrieval timing and SQLite file sizes remain `unsupported` without a live local `renews` run.",
            self.local_retrieval_comparison.article_batch_size,
            self.local_retrieval_comparison.over_plus_article_round_trips,
            self.local_retrieval_comparison.over_plus_article_logical_ticks,
            self.local_retrieval_comparison
                .gossip_notify_plus_pull_round_trips,
            self.local_retrieval_comparison
                .gossip_notify_plus_pull_logical_ticks,
        )
        .expect("md write");
        md
    }
}

pub fn run_renews_sqlite_gc_suite() -> Result<RenewsSqliteGcSuiteReport, String> {
    let fixture_endpoint = "local-fixture://127.0.0.1:11999";
    let fixture_db_label = "local-chatty-bot-fixture.sqlite";
    validate_local_renews_target(fixture_endpoint, fixture_db_label, true)?;

    let production_slime_guard_rejected =
        validate_local_renews_target("slime.onix.computer:119", "prod-slime.sqlite", true).is_err();

    let pre_fix_baseline = simulate_renews_storage_fixture(RetentionMode::PreFixBaseline0b147817);
    let post_fix_gc_contract = simulate_renews_storage_fixture(RetentionMode::PostFixGcContract);
    let negative_control_broken_post_fix =
        simulate_renews_storage_fixture(RetentionMode::NegativeControlBrokenPostFix);
    let local_retrieval_comparison = LocalRetrievalComparison::evaluate(20);

    Ok(RenewsSqliteGcSuiteReport {
        schema: RENEWS_SQLITE_GC_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_runtime_status: EvidenceClass::UnavailableExternalRuntime,
        fixture_endpoint: fixture_endpoint.into(),
        fixture_db_label: fixture_db_label.into(),
        production_slime_guard_rejected,
        pre_fix_baseline,
        post_fix_gc_contract,
        negative_control_broken_post_fix,
        local_retrieval_comparison,
    })
}
