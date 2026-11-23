//! Issue #28: Default-off local one-engine two-worker worker-loss recovery experiment
//! pinning `@rivet-dev/pi` 0.5.6 (`88392bee`), `rivetkit` 3.1.1 (`319e4d29`), and
//! `Pi Durable` 1.5.2 (`b4afdddf`) with a scripted non-network model, single-transaction
//! `(tick_record, progress)` commits, no-heartbeat vs `crash_policy: "restart"` vs
//! durable scheduled heartbeat arms, split-transaction negative control, and strict
//! `Unsupported` classification for any missing engine, package, or reconstructed-spike gap.

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;

pub const RIVET_WORKER_LOSS_SCHEMA_V1: &str = "systems-lab.rivet-worker-loss.v1";
pub const RIVET_PI_VERSION: &str = "0.5.6";
pub const RIVET_PI_REV: &str = "88392beec41fafe0673b3f797bae92a2c1313754";
pub const RIVETKIT_VERSION: &str = "3.1.1";
pub const RIVETKIT_REV: &str = "319e4d2940089bc6db42d2f99c6d83dcd33aaa3a";
pub const PI_DURABLE_VERSION: &str = "1.5.2";
pub const PI_DURABLE_REV: &str = "b4afdddf44e059c67ccf5097e5317d913521b470";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPolicyMode {
    None,
    Restart,
}

impl CrashPolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Restart => "restart",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryArmKind {
    NoHeartbeatCrashPolicyNone,
    NoHeartbeatCrashPolicyRestart,
    ScheduledHeartbeatCrashPolicyRestart,
    NegativeControlSplitNonAtomicCommit,
}

impl RecoveryArmKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoHeartbeatCrashPolicyNone => "no_heartbeat_crash_policy_none",
            Self::NoHeartbeatCrashPolicyRestart => "no_heartbeat_crash_policy_restart",
            Self::ScheduledHeartbeatCrashPolicyRestart => {
                "scheduled_heartbeat_crash_policy_restart"
            }
            Self::NegativeControlSplitNonAtomicCommit => "negative_control_split_non_atomic_commit",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostKillBehavior {
    ContinuedOnSurvivingWorkerUnassisted,
    StayedAtLastCommittedTickUntilExplicitCall,
    ResumedViaDurableHeartbeatOnSurvivingWorker,
    TickAnomalyDetected,
}

impl PostKillBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContinuedOnSurvivingWorkerUnassisted => {
                "continued_on_surviving_worker_unassisted"
            }
            Self::StayedAtLastCommittedTickUntilExplicitCall => {
                "stayed_at_last_committed_tick_until_explicit_call"
            }
            Self::ResumedViaDurableHeartbeatOnSurvivingWorker => {
                "resumed_via_durable_heartbeat_on_surviving_worker"
            }
            Self::TickAnomalyDetected => "tick_anomaly_detected",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimePrerequisiteCheck {
    pub local_rivet_engine_present: bool,
    pub pinned_packages_present: bool,
    pub spike_source_available: bool,
    pub status: String,
    pub confirms_blog_article: bool,
    pub reason: String,
}

/// Strictly classifies any missing engine, missing pinned package, or unpublished
/// reconstructed-spike gap as `unsupported` — NEVER as a pass or confirmation!
pub fn evaluate_rivet_runtime_prerequisites(
    local_rivet_engine_present: bool,
    pinned_packages_present: bool,
    spike_source_available: bool,
) -> RuntimePrerequisiteCheck {
    let mut gaps = Vec::new();
    if !local_rivet_engine_present {
        gaps.push("local Rivet engine unavailable");
    }
    if !pinned_packages_present {
        gaps.push("pinned @rivet-dev/pi@0.5.6 / rivetkit@3.1.1 / Pi Durable@1.5.2 unavailable");
    }
    if !spike_source_available {
        gaps.push("author spike source unpublished (reconstructed-spike gap)");
    }
    if gaps.is_empty() {
        RuntimePrerequisiteCheck {
            local_rivet_engine_present: true,
            pinned_packages_present: true,
            spike_source_available: true,
            status: "ready_for_opt_in_local_run".into(),
            confirms_blog_article: false,
            reason: "prerequisites present; live measurement still required before any claim"
                .into(),
        }
    } else {
        RuntimePrerequisiteCheck {
            local_rivet_engine_present,
            pinned_packages_present,
            spike_source_available,
            status: "unsupported".into(),
            confirms_blog_article: false,
            reason: format!(
                "treated as unsupported (never pass or article confirmation): {}",
                gaps.join("; ")
            ),
        }
    }
}

impl RuntimePrerequisiteCheck {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "local_rivet_engine_present",
                JsonValue::Bool(self.local_rivet_engine_present),
            ),
            (
                "pinned_packages_present",
                JsonValue::Bool(self.pinned_packages_present),
            ),
            (
                "spike_source_available",
                JsonValue::Bool(self.spike_source_available),
            ),
            ("status", JsonValue::str(&self.status)),
            (
                "confirms_blog_article",
                JsonValue::Bool(self.confirms_blog_article),
            ),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentTickAudit {
    pub agent_id: String,
    pub initial_worker: String,
    pub final_worker: String,
    pub target_ticks: u64,
    pub committed_tick_at_kill: u64,
    pub committed_tick_after_idle_window: u64,
    pub final_committed_tick: u64,
    pub recorded_tick_trace: Vec<u64>,
    pub missing_ticks: Vec<u64>,
    pub repeated_ticks: Vec<u64>,
    pub unexpected_ticks: Vec<u64>,
    pub resumed_without_explicit_call: bool,
    pub resumed_after_explicit_call: bool,
    pub trace_exact: bool,
}

impl AgentTickAudit {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("agent_id", JsonValue::str(&self.agent_id)),
            ("initial_worker", JsonValue::str(&self.initial_worker)),
            ("final_worker", JsonValue::str(&self.final_worker)),
            ("target_ticks", JsonValue::UInt(self.target_ticks)),
            (
                "committed_tick_at_kill",
                JsonValue::UInt(self.committed_tick_at_kill),
            ),
            (
                "committed_tick_after_idle_window",
                JsonValue::UInt(self.committed_tick_after_idle_window),
            ),
            (
                "final_committed_tick",
                JsonValue::UInt(self.final_committed_tick),
            ),
            (
                "recorded_tick_trace",
                JsonValue::Array(
                    self.recorded_tick_trace
                        .iter()
                        .copied()
                        .map(JsonValue::UInt)
                        .collect(),
                ),
            ),
            (
                "missing_ticks",
                JsonValue::Array(
                    self.missing_ticks
                        .iter()
                        .copied()
                        .map(JsonValue::UInt)
                        .collect(),
                ),
            ),
            (
                "repeated_ticks",
                JsonValue::Array(
                    self.repeated_ticks
                        .iter()
                        .copied()
                        .map(JsonValue::UInt)
                        .collect(),
                ),
            ),
            (
                "unexpected_ticks",
                JsonValue::Array(
                    self.unexpected_ticks
                        .iter()
                        .copied()
                        .map(JsonValue::UInt)
                        .collect(),
                ),
            ),
            (
                "resumed_without_explicit_call",
                JsonValue::Bool(self.resumed_without_explicit_call),
            ),
            (
                "resumed_after_explicit_call",
                JsonValue::Bool(self.resumed_after_explicit_call),
            ),
            ("trace_exact", JsonValue::Bool(self.trace_exact)),
        ])
    }
}

/// Audits a recorded tick sequence against `1..=target_ticks`, returning
/// `(missing, repeated, unexpected_out_of_range)`. Out-of-range ticks such as `0`
/// or `> target_ticks` are NEVER ignored.
pub fn audit_tick_sequence(target_ticks: u64, trace: &[u64]) -> (Vec<u64>, Vec<u64>, Vec<u64>) {
    let mut counts: BTreeMap<u64, u64> = BTreeMap::new();
    for &t in trace {
        *counts.entry(t).or_insert(0) += 1;
    }
    let mut missing = Vec::new();
    let mut repeated = Vec::new();
    let mut unexpected = Vec::new();
    for expected in 1..=target_ticks {
        match counts.get(&expected).copied().unwrap_or(0) {
            0 => missing.push(expected),
            1 => {}
            _ => repeated.push(expected),
        }
    }
    for (&tick, &count) in &counts {
        if tick == 0 || tick > target_ticks {
            unexpected.push(tick);
            if count > 1 {
                repeated.push(tick);
            }
        }
    }
    (missing, repeated, unexpected)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerLossArmResult {
    pub arm: RecoveryArmKind,
    pub crash_policy: CrashPolicyMode,
    pub heartbeat_enabled: bool,
    pub atomic_tick_progress_commit: bool,
    pub killed_worker: String,
    pub surviving_worker: String,
    pub kill_at_tick: u64,
    pub idle_observation_window_ticks: u64,
    pub killed_worker_behavior: PostKillBehavior,
    pub total_missing_ticks: usize,
    pub total_repeated_ticks: usize,
    pub total_unexpected_ticks: usize,
    pub all_agents_exact: bool,
    pub agents: Vec<AgentTickAudit>,
    pub wall_clock_recovery_ms: EvidenceValue<u64>,
}

impl WorkerLossArmResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            ("crash_policy", JsonValue::str(self.crash_policy.as_str())),
            ("heartbeat_enabled", JsonValue::Bool(self.heartbeat_enabled)),
            (
                "atomic_tick_progress_commit",
                JsonValue::Bool(self.atomic_tick_progress_commit),
            ),
            ("killed_worker", JsonValue::str(&self.killed_worker)),
            ("surviving_worker", JsonValue::str(&self.surviving_worker)),
            ("kill_at_tick", JsonValue::UInt(self.kill_at_tick)),
            (
                "idle_observation_window_ticks",
                JsonValue::UInt(self.idle_observation_window_ticks),
            ),
            (
                "killed_worker_behavior",
                JsonValue::str(self.killed_worker_behavior.as_str()),
            ),
            (
                "total_missing_ticks",
                JsonValue::UInt(self.total_missing_ticks as u64),
            ),
            (
                "total_repeated_ticks",
                JsonValue::UInt(self.total_repeated_ticks as u64),
            ),
            (
                "total_unexpected_ticks",
                JsonValue::UInt(self.total_unexpected_ticks as u64),
            ),
            ("all_agents_exact", JsonValue::Bool(self.all_agents_exact)),
            (
                "agents",
                JsonValue::Array(self.agents.iter().map(AgentTickAudit::to_json).collect()),
            ),
            (
                "wall_clock_recovery_ms",
                self.wall_clock_recovery_ms.to_json(),
            ),
        ])
    }
}

/// Discrete-event local 1-engine, 2-worker scripted-model actor recovery simulator.
pub fn simulate_worker_loss_arm(arm: RecoveryArmKind) -> WorkerLossArmResult {
    let target_ticks = 6u64;
    let kill_at_tick = 2u64;
    let idle_window = 10u64;

    let (crash_policy, heartbeat_enabled, atomic_commit) = match arm {
        RecoveryArmKind::NoHeartbeatCrashPolicyNone => (CrashPolicyMode::None, false, true),
        RecoveryArmKind::NoHeartbeatCrashPolicyRestart => (CrashPolicyMode::Restart, false, true),
        RecoveryArmKind::ScheduledHeartbeatCrashPolicyRestart => {
            (CrashPolicyMode::Restart, true, true)
        }
        RecoveryArmKind::NegativeControlSplitNonAtomicCommit => {
            (CrashPolicyMode::Restart, true, false)
        }
    };

    let placements = [
        ("agent-1", "worker-a"),
        ("agent-2", "worker-a"),
        ("agent-3", "worker-b"),
        ("agent-4", "worker-b"),
    ];

    let mut agents = Vec::new();
    let mut total_missing = 0usize;
    let mut total_repeated = 0usize;
    let mut total_unexpected = 0usize;

    for (agent_id, initial_worker) in placements {
        let on_killed_worker = initial_worker == "worker-a";
        let mut trace = Vec::new();
        let mut committed_progress = 0u64;

        // Pre-kill ticks 1..=kill_at_tick
        for t in 1..=kill_at_tick {
            trace.push(t);
            committed_progress = t;
        }
        let committed_at_kill = committed_progress;

        // Negative control: crash occurs BETWEEN writing tick record (t=3) and committing
        // progress cursor (still 2) on killed worker!
        if on_killed_worker && !atomic_commit {
            trace.push(kill_at_tick + 1); // tick 3 written to log, progress stays 2!
        }

        let (final_worker, committed_after_idle, resumed_unassisted, resumed_explicit) =
            if !on_killed_worker {
                // Surviving worker-b finishes unaffected
                for t in (committed_progress + 1)..=target_ticks {
                    trace.push(t);
                    committed_progress = t;
                }
                (initial_worker.to_string(), committed_progress, true, false)
            } else if heartbeat_enabled {
                // Durable scheduled heartbeat fires on surviving worker-b and opens harness
                // while committed_progress < target_ticks
                for t in (committed_progress + 1)..=target_ticks {
                    trace.push(t);
                    committed_progress = t;
                }
                ("worker-b".to_string(), committed_progress, true, false)
            } else {
                // No heartbeat: even with crash_policy: "restart", actors stay at last
                // committed tick across the idle observation window until explicitly called.
                let after_idle = committed_progress;
                // Explicit external call after observation window resumes on surviving worker-b
                for t in (committed_progress + 1)..=target_ticks {
                    trace.push(t);
                    committed_progress = t;
                }
                ("worker-b".to_string(), after_idle, false, true)
            };

        let (missing, repeated, unexpected) = audit_tick_sequence(target_ticks, &trace);
        total_missing += missing.len();
        total_repeated += repeated.len();
        total_unexpected += unexpected.len();
        let trace_exact = missing.is_empty() && repeated.is_empty() && unexpected.is_empty();

        agents.push(AgentTickAudit {
            agent_id: agent_id.into(),
            initial_worker: initial_worker.into(),
            final_worker,
            target_ticks,
            committed_tick_at_kill: committed_at_kill,
            committed_tick_after_idle_window: committed_after_idle,
            final_committed_tick: committed_progress,
            recorded_tick_trace: trace,
            missing_ticks: missing,
            repeated_ticks: repeated,
            unexpected_ticks: unexpected,
            resumed_without_explicit_call: resumed_unassisted,
            resumed_after_explicit_call: resumed_explicit,
            trace_exact,
        });
    }

    let all_agents_exact = total_missing == 0 && total_repeated == 0 && total_unexpected == 0;
    let killed_worker_behavior = if !all_agents_exact {
        PostKillBehavior::TickAnomalyDetected
    } else if heartbeat_enabled {
        PostKillBehavior::ResumedViaDurableHeartbeatOnSurvivingWorker
    } else {
        PostKillBehavior::StayedAtLastCommittedTickUntilExplicitCall
    };

    WorkerLossArmResult {
        arm,
        crash_policy,
        heartbeat_enabled,
        atomic_tick_progress_commit: atomic_commit,
        killed_worker: "worker-a".into(),
        surviving_worker: "worker-b".into(),
        kill_at_tick,
        idle_observation_window_ticks: idle_window,
        killed_worker_behavior,
        total_missing_ticks: total_missing,
        total_repeated_ticks: total_repeated,
        total_unexpected_ticks: total_unexpected,
        all_agents_exact,
        agents,
        wall_clock_recovery_ms: EvidenceValue::Unsupported {
            reason: "wall-clock recovery requires live local Rivet engine and Node workers".into(),
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RivetWorkerLossSuiteReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_runtime_status: EvidenceClass,
    pub default_off: bool,
    pub runtime_prerequisites: RuntimePrerequisiteCheck,
    pub arms: Vec<WorkerLossArmResult>,
}

impl RivetWorkerLossSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            ("evidence_class", JsonValue::str(self.evidence_class.as_str())),
            (
                "external_runtime_status",
                JsonValue::str(self.external_runtime_status.as_str()),
            ),
            ("default_off", JsonValue::Bool(self.default_off)),
            (
                "pinned_revisions",
                JsonValue::object([
                    (
                        "rivet_dev_pi",
                        JsonValue::object([
                            ("version", JsonValue::str(RIVET_PI_VERSION)),
                            ("revision", JsonValue::str(RIVET_PI_REV)),
                            ("repo", JsonValue::str("rivet-dev/agents")),
                        ]),
                    ),
                    (
                        "rivetkit",
                        JsonValue::object([
                            ("version", JsonValue::str(RIVETKIT_VERSION)),
                            ("revision", JsonValue::str(RIVETKIT_REV)),
                            ("repo", JsonValue::str("rivet-dev/rivet")),
                        ]),
                    ),
                    (
                        "pi_durable",
                        JsonValue::object([
                            ("version", JsonValue::str(PI_DURABLE_VERSION)),
                            ("revision", JsonValue::str(PI_DURABLE_REV)),
                            ("repo", JsonValue::str("earendil-works/pi")),
                        ]),
                    ),
                ]),
            ),
            (
                "topology",
                JsonValue::object([
                    ("engines", JsonValue::UInt(1)),
                    ("workers", JsonValue::UInt(2)),
                    ("model_mode", JsonValue::str("scripted_non_network_model")),
                    ("uses_rivet_cloud_or_paid_api", JsonValue::Bool(false)),
                ]),
            ),
            (
                "protocol_commands",
                JsonValue::object([
                    (
                        "contract_harness_command",
                        JsonValue::str("systems-lab rivet-worker-loss --out <NEW_DIR>"),
                    ),
                    (
                        "live_engine_command",
                        JsonValue::str("unavailable_external_runtime (default-off local Rivet engine + 2 worker processes)"),
                    ),
                    (
                        "tick_commit_contract",
                        JsonValue::str("single storage transaction committing (tick_record, agent_progress) atomically"),
                    ),
                ]),
            ),
            (
                "fault_schedule",
                JsonValue::object([
                    ("fault_kind", JsonValue::str("forced_kill_sigkill_worker_a")),
                    ("kill_after_committed_tick", JsonValue::UInt(2)),
                    ("target_ticks_per_agent", JsonValue::UInt(6)),
                    (
                        "agent_placement",
                        JsonValue::str("agent-1, agent-2 on worker-a; agent-3, agent-4 on worker-b"),
                    ),
                ]),
            ),
            (
                "observation_windows",
                JsonValue::object([
                    ("immediate_post_kill_window_ticks", JsonValue::UInt(2)),
                    ("extended_idle_window_ticks", JsonValue::UInt(10)),
                    (
                        "explicit_call_or_heartbeat_window_ticks",
                        JsonValue::UInt(10),
                    ),
                    (
                        "tick_counting_rule",
                        JsonValue::str(
                            "Every recorded tick audited against 1..=target_ticks; missing, repeated, or unexpected out-of-range ticks fail trace_exact",
                        ),
                    ),
                ]),
            ),
            (
                "runtime_prerequisites",
                self.runtime_prerequisites.to_json(),
            ),
            (
                "arms",
                JsonValue::Array(self.arms.iter().map(WorkerLossArmResult::to_json).collect()),
            ),
            (
                "boundaries_and_disclaimers",
                JsonValue::object([
                    (
                        "molten_golem_issue_11_unchanged",
                        JsonValue::Bool(true),
                    ),
                    (
                        "adds_rivet_to_molten_lattice_or_animus",
                        JsonValue::Bool(false),
                    ),
                    (
                        "cross_host_fencing_owner",
                        JsonValue::str("brittonr/aspen#20"),
                    ),
                    (
                        "workload_checkpoint_hooks_owner",
                        JsonValue::str("OnixResearch/lattice#12"),
                    ),
                    (
                        "evidence_disclaimer",
                        JsonValue::str(
                            "A local two-process result is not evidence of power-loss durability, network partitions, Rivet Cloud behavior, or general exactly-once/fencing guarantees.",
                        ),
                    ),
                ]),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        writeln!(
            md,
            "# Issue #28: Default-Off Worker-Loss Recovery on Pinned Rivet & Pi Durable\n\n\
             - **Evidence class**: `{}` (live local Rivet engine & workers: `{}`)\n\
             - **Live prerequisite gate**: `{}` (confirms article: `{}`) — {}\n\
             - **Pinned stack**: `@rivet-dev/pi` `{}` (`{}`), `rivetkit` `{}` (`{}`), `Pi Durable` `{}` (`{}`)\n\
             - **Topology**: 1 local engine, 2 workers (`worker-a`, `worker-b`), scripted non-network model, default-off\n\n\
             ## Contract-Harness Recovery Arms (Forced Kill of `worker-a` at Tick 2 of 6)\n\n\
             | Arm | Crash Policy | Heartbeat | Atomic Commit | Killed-Worker Behavior | Missing / Repeated Ticks | Exact |\n\
             | --- | --- | --- | --- | --- | --- | --- |",
            self.evidence_class.as_str(),
            self.external_runtime_status.as_str(),
            self.runtime_prerequisites.status,
            self.runtime_prerequisites.confirms_blog_article,
            self.runtime_prerequisites.reason,
            RIVET_PI_VERSION,
            RIVET_PI_REV,
            RIVETKIT_VERSION,
            RIVETKIT_REV,
            PI_DURABLE_VERSION,
            PI_DURABLE_REV,
        )
        .expect("md write");
        for arm in &self.arms {
            writeln!(
                md,
                "| `{}` | `{}` | {} | {} | `{}` | {} / {} | {} |",
                arm.arm.as_str(),
                arm.crash_policy.as_str(),
                arm.heartbeat_enabled,
                arm.atomic_tick_progress_commit,
                arm.killed_worker_behavior.as_str(),
                arm.total_missing_ticks,
                arm.total_repeated_ticks,
                arm.all_agents_exact,
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Boundaries & Non-Goals\n\n\
             - Missing engine, package, or unpublished spike source stays `unsupported`, never a pass or confirmation of unverified blog claims.\n\
             - Does NOT add Rivet or Pi Durable to Molten, Lattice, or Animus, and does NOT widen `systems-lab#11`.\n\
             - Cross-host fencing stays with `brittonr/aspen#20`; checkpoint hooks stay with `OnixResearch/lattice#12`.\n\
             - Not evidence of power-loss durability, network partitions, Rivet Cloud, streaming, sandboxes, auth, cron, or general exactly-once guarantees."
        )
        .expect("md write");
        md
    }
}

pub fn run_rivet_worker_loss_suite() -> Result<RivetWorkerLossSuiteReport, String> {
    let runtime_prerequisites = evaluate_rivet_runtime_prerequisites(false, false, false);
    let arms = vec![
        simulate_worker_loss_arm(RecoveryArmKind::NoHeartbeatCrashPolicyNone),
        simulate_worker_loss_arm(RecoveryArmKind::NoHeartbeatCrashPolicyRestart),
        simulate_worker_loss_arm(RecoveryArmKind::ScheduledHeartbeatCrashPolicyRestart),
        simulate_worker_loss_arm(RecoveryArmKind::NegativeControlSplitNonAtomicCommit),
    ];

    Ok(RivetWorkerLossSuiteReport {
        schema: RIVET_WORKER_LOSS_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_runtime_status: EvidenceClass::UnavailableExternalRuntime,
        default_off: true,
        runtime_prerequisites,
        arms,
    })
}
