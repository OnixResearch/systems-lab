//! Issue #13: Compare shell access with qualified typed native tools on
//! independently checked repair tasks.
//!
//! Freezes underlying binaries, permissions, model/policy, budgets, and
//! independent evaluator; rejects silent substitution or hidden warmup; runs
//! counterbalanced `AB`/`BA` cohorts (`single_worker_fresh`,
//! `two_workers_shared_service` counting shared deployment residency once, and
//! `cold_vs_retained_session` with strict cross-task reset); enforces
//! `cancellation_requested != observed_termination != released_capacity`;
//! includes misleading tool-PASS and unrelated-setup-failure false-success
//! controls; and enforces correctness-before-benchmarking on performance-repair
//! tasks.

use std::collections::BTreeSet;
use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::throughput::CostPerAcceptedResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolSurfaceArm {
    ShellSurface,
    TypedNativeToolsSurface,
}

impl ToolSurfaceArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShellSurface => "shell_surface",
            Self::TypedNativeToolsSurface => "typed_native_tools_surface",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeToolCohortKind {
    SingleWorkerFresh,
    TwoWorkersSharedService,
    ColdVsRetainedSession,
}

impl NativeToolCohortKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingleWorkerFresh => "single_worker_fresh",
            Self::TwoWorkersSharedService => "two_workers_shared_service",
            Self::ColdVsRetainedSession => "cold_vs_retained_session",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeTaskOutcome {
    Accepted,
    Rejected,
    Failed,
    TimedOut,
    Cancelled,
    Unverified,
    Unsupported,
    Unresolved,
}

impl NativeTaskOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Unverified => "unverified",
            Self::Unsupported => "unsupported",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmFreezeIdentity {
    pub task_population_id: String,
    pub checker_id: String,
    pub model_config_id: String,
    pub base_agent_policy_id: String,
    pub underlying_binaries_digest: String,
    pub effective_permissions_id: String,
    pub aggregate_budget_id: String,
    pub build_cache_state: String,
    pub declared_interface_guidance: String,
}

pub fn validate_arm_freeze(
    baseline: &ArmFreezeIdentity,
    candidate: &ArmFreezeIdentity,
) -> Result<(), String> {
    if baseline.task_population_id != candidate.task_population_id {
        return Err("silent task population substitution rejected".into());
    }
    if baseline.checker_id != candidate.checker_id {
        return Err("silent independent checker substitution rejected".into());
    }
    if baseline.model_config_id != candidate.model_config_id {
        return Err("silent model configuration substitution rejected".into());
    }
    if baseline.base_agent_policy_id != candidate.base_agent_policy_id {
        return Err("silent base agent policy substitution rejected".into());
    }
    if baseline.underlying_binaries_digest != candidate.underlying_binaries_digest {
        return Err("silent compiler/debugger/sanitizer binary substitution rejected".into());
    }
    if baseline.effective_permissions_id != candidate.effective_permissions_id {
        return Err("effective permissions mismatch across tool surfaces rejected".into());
    }
    if baseline.aggregate_budget_id != candidate.aggregate_budget_id {
        return Err("aggregate budget mismatch across tool surfaces rejected".into());
    }
    if baseline.build_cache_state != candidate.build_cache_state {
        return Err(
            "unisolated build cache warmup difference cannot be credited to typed surface".into(),
        );
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleFaultReconciliation {
    pub fault_case: String,
    pub cancellation_requested: bool,
    pub observed_termination: bool,
    pub released_capacity: bool,
    pub owner_reconciled: bool,
    pub resulting_status: NativeTaskOutcome,
}

impl LifecycleFaultReconciliation {
    /// Enforce that requested cancellation alone NEVER implies observed
    /// termination or released capacity; uncertain effects stay `Unresolved`.
    pub fn is_valid(&self) -> bool {
        if self.released_capacity && !self.observed_termination {
            return false;
        }
        if self.cancellation_requested && !self.observed_termination && !self.owner_reconciled {
            return self.resulting_status == NativeTaskOutcome::Unresolved;
        }
        true
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("fault_case", JsonValue::str(&self.fault_case)),
            (
                "cancellation_requested",
                JsonValue::Bool(self.cancellation_requested),
            ),
            (
                "observed_termination",
                JsonValue::Bool(self.observed_termination),
            ),
            ("released_capacity", JsonValue::Bool(self.released_capacity)),
            ("owner_reconciled", JsonValue::Bool(self.owner_reconciled)),
            (
                "resulting_status",
                JsonValue::str(self.resulting_status.as_str()),
            ),
            ("invariant_valid", JsonValue::Bool(self.is_valid())),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeTaskAttemptRecord {
    pub task_id: String,
    pub worker_id: String,
    pub attempt_index: u32,
    pub ack_id: String,
    pub tool_pass_reported: bool,
    pub mcp_ok_reported: bool,
    pub process_exit_zero: bool,
    pub independent_evaluator_passed: bool,
    pub unrelated_setup_failure: bool,
    pub outcome: NativeTaskOutcome,
    pub end_to_end_ticks: u64,
    pub worker_native_cost_units: u64,
    pub model_request_cost_units: u64,
    pub cleanup_cost_units: u64,
    pub evaluator_cost_units: EvidenceValue<u64>,
    pub cross_task_state_reset_verified: bool,
}

impl NativeTaskAttemptRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("task_id", JsonValue::str(&self.task_id)),
            ("worker_id", JsonValue::str(&self.worker_id)),
            (
                "attempt_index",
                JsonValue::UInt(u64::from(self.attempt_index)),
            ),
            ("ack_id", JsonValue::str(&self.ack_id)),
            (
                "tool_pass_reported",
                JsonValue::Bool(self.tool_pass_reported),
            ),
            ("mcp_ok_reported", JsonValue::Bool(self.mcp_ok_reported)),
            ("process_exit_zero", JsonValue::Bool(self.process_exit_zero)),
            (
                "independent_evaluator_passed",
                JsonValue::Bool(self.independent_evaluator_passed),
            ),
            (
                "unrelated_setup_failure",
                JsonValue::Bool(self.unrelated_setup_failure),
            ),
            ("outcome", JsonValue::str(self.outcome.as_str())),
            ("end_to_end_ticks", JsonValue::UInt(self.end_to_end_ticks)),
            (
                "worker_native_cost_units",
                JsonValue::UInt(self.worker_native_cost_units),
            ),
            (
                "model_request_cost_units",
                JsonValue::UInt(self.model_request_cost_units),
            ),
            (
                "cleanup_cost_units",
                JsonValue::UInt(self.cleanup_cost_units),
            ),
            ("evaluator_cost_units", self.evaluator_cost_units.to_json()),
            (
                "cross_task_state_reset_verified",
                JsonValue::Bool(self.cross_task_state_reset_verified),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerformanceRepairGateRecord {
    pub task_id: String,
    pub correctness_admitted_before_benchmark: bool,
    pub instrumented_diagnostics_separate_from_scored_timing: bool,
    pub final_eval_separate_from_adaptive_selection: bool,
    pub no_change_control_retained: bool,
    pub raw_scored_ticks_baseline: Vec<u64>,
    pub raw_scored_ticks_candidate: Vec<u64>,
    pub physical_speedup_claimed: bool,
}

impl PerformanceRepairGateRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("task_id", JsonValue::str(&self.task_id)),
            (
                "correctness_admitted_before_benchmark",
                JsonValue::Bool(self.correctness_admitted_before_benchmark),
            ),
            (
                "instrumented_diagnostics_separate_from_scored_timing",
                JsonValue::Bool(self.instrumented_diagnostics_separate_from_scored_timing),
            ),
            (
                "final_eval_separate_from_adaptive_selection",
                JsonValue::Bool(self.final_eval_separate_from_adaptive_selection),
            ),
            (
                "no_change_control_retained",
                JsonValue::Bool(self.no_change_control_retained),
            ),
            (
                "raw_scored_ticks_baseline",
                JsonValue::Array(
                    self.raw_scored_ticks_baseline
                        .iter()
                        .map(|&v| JsonValue::UInt(v))
                        .collect(),
                ),
            ),
            (
                "raw_scored_ticks_candidate",
                JsonValue::Array(
                    self.raw_scored_ticks_candidate
                        .iter()
                        .map(|&v| JsonValue::UInt(v))
                        .collect(),
                ),
            ),
            (
                "physical_speedup_claimed",
                JsonValue::Bool(self.physical_speedup_claimed),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeToolArmSummary {
    pub cohort: NativeToolCohortKind,
    pub arm: ToolSurfaceArm,
    pub session_mode: String,
    pub counterbalanced_order: String,
    pub preparation_warmup_ticks: u64,
    pub distinct_workers_observed: Vec<String>,
    pub shared_deployment_generation: Option<String>,
    pub shared_deployment_generations_counted_once: Vec<String>,
    pub shared_deployment_counted_once: bool,
    pub planned: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub cancelled: usize,
    pub unverified: usize,
    pub unsupported: usize,
    pub unresolved: usize,
    pub state_leak_quarantined_count: usize,
    pub duplicate_acks_ignored: u32,
    pub misleading_tool_pass_rejected_by_evaluator: bool,
    pub unrelated_setup_failure_not_credited_as_detection: bool,
    pub total_known_cost_units: u64,
    pub unknown_cost_fields: usize,
    pub cost_per_accepted_task: CostPerAcceptedResult,
    pub physical_tasks_per_sec: EvidenceValue<u64>,
    pub comparative_outcome: ComparativeOutcome,
    pub attempt_records: Vec<NativeTaskAttemptRecord>,
}

impl NativeToolArmSummary {
    pub fn conserved(&self) -> bool {
        self.accepted
            + self.rejected
            + self.failed
            + self.timed_out
            + self.cancelled
            + self.unverified
            + self.unsupported
            + self.unresolved
            == self.planned
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("cohort", JsonValue::str(self.cohort.as_str())),
            ("arm", JsonValue::str(self.arm.as_str())),
            ("session_mode", JsonValue::str(&self.session_mode)),
            (
                "counterbalanced_order",
                JsonValue::str(&self.counterbalanced_order),
            ),
            (
                "preparation_warmup_ticks",
                JsonValue::UInt(self.preparation_warmup_ticks),
            ),
            (
                "distinct_workers_observed",
                JsonValue::Array(
                    self.distinct_workers_observed
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "shared_deployment_generation",
                JsonValue::opt_str(self.shared_deployment_generation.as_deref()),
            ),
            (
                "shared_deployment_generations_counted_once",
                JsonValue::Array(
                    self.shared_deployment_generations_counted_once
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "shared_deployment_counted_once",
                JsonValue::Bool(self.shared_deployment_counted_once),
            ),
            ("planned", JsonValue::UInt(self.planned as u64)),
            ("accepted", JsonValue::UInt(self.accepted as u64)),
            ("rejected", JsonValue::UInt(self.rejected as u64)),
            ("failed", JsonValue::UInt(self.failed as u64)),
            ("timed_out", JsonValue::UInt(self.timed_out as u64)),
            ("cancelled", JsonValue::UInt(self.cancelled as u64)),
            ("unverified", JsonValue::UInt(self.unverified as u64)),
            ("unsupported", JsonValue::UInt(self.unsupported as u64)),
            ("unresolved", JsonValue::UInt(self.unresolved as u64)),
            (
                "state_leak_quarantined_count",
                JsonValue::UInt(self.state_leak_quarantined_count as u64),
            ),
            ("population_conserved", JsonValue::Bool(self.conserved())),
            (
                "duplicate_acks_ignored",
                JsonValue::UInt(u64::from(self.duplicate_acks_ignored)),
            ),
            (
                "misleading_tool_pass_rejected_by_evaluator",
                JsonValue::Bool(self.misleading_tool_pass_rejected_by_evaluator),
            ),
            (
                "unrelated_setup_failure_not_credited_as_detection",
                JsonValue::Bool(self.unrelated_setup_failure_not_credited_as_detection),
            ),
            (
                "total_known_cost_units",
                JsonValue::UInt(self.total_known_cost_units),
            ),
            (
                "unknown_cost_fields",
                JsonValue::UInt(self.unknown_cost_fields as u64),
            ),
            (
                "cost_per_accepted_task",
                self.cost_per_accepted_task.to_json(),
            ),
            (
                "physical_tasks_per_sec",
                self.physical_tasks_per_sec.to_json(),
            ),
            (
                "comparative_outcome",
                JsonValue::str(self.comparative_outcome.as_str()),
            ),
            (
                "attempt_records",
                JsonValue::Array(
                    self.attempt_records
                        .iter()
                        .map(NativeTaskAttemptRecord::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

#[allow(clippy::too_many_arguments)]
pub fn summarize_native_tool_arm(
    cohort: NativeToolCohortKind,
    arm: ToolSurfaceArm,
    session_mode: &str,
    counterbalanced_order: &str,
    preparation_warmup_ticks: u64,
    shared_deployment_generation: Option<&str>,
    planned_task_ids: &[&str],
    records: &[NativeTaskAttemptRecord],
    comparative_outcome: ComparativeOutcome,
) -> NativeToolArmSummary {
    let mut seen_acks = BTreeSet::new();
    let mut distinct_workers = BTreeSet::new();
    let mut shared_gens_counted = BTreeSet::new();
    let mut duplicate_acks_ignored = 0u32;
    let mut total_known_cost_units = preparation_warmup_ticks;
    let mut unknown_cost_fields = 0usize;
    let mut misleading_rejected = false;
    let mut unrelated_setup_not_credited = false;
    let mut state_leak_quarantined_count = 0usize;

    if let Some(gen) = shared_deployment_generation {
        shared_gens_counted.insert(gen.to_string());
    }

    let mut per_task_final: std::collections::BTreeMap<&str, NativeTaskOutcome> =
        std::collections::BTreeMap::new();

    for rec in records {
        if !seen_acks.insert(rec.ack_id.clone()) {
            duplicate_acks_ignored += 1;
            continue;
        }
        distinct_workers.insert(rec.worker_id.clone());
        // Failed & cleanup costs always retained
        total_known_cost_units = total_known_cost_units
            .saturating_add(rec.worker_native_cost_units)
            .saturating_add(rec.model_request_cost_units)
            .saturating_add(rec.cleanup_cost_units);
        match rec.evaluator_cost_units {
            EvidenceValue::Measured(v) | EvidenceValue::Derived(v) => {
                total_known_cost_units = total_known_cost_units.saturating_add(v);
            }
            EvidenceValue::Unknown { .. } | EvidenceValue::Unsupported { .. } => {
                unknown_cost_fields += 1;
            }
        }

        if rec.tool_pass_reported
            && rec.mcp_ok_reported
            && rec.process_exit_zero
            && !rec.independent_evaluator_passed
        {
            misleading_rejected = true;
        }
        if rec.unrelated_setup_failure && rec.outcome == NativeTaskOutcome::Unverified {
            unrelated_setup_not_credited = true;
        }

        // Enforce cross-task state reset: leaked session state MUST quarantine as Unresolved
        // and NEVER be accepted even if independent_evaluator_passed was true!
        let derived_outcome = if !rec.cross_task_state_reset_verified {
            state_leak_quarantined_count += 1;
            NativeTaskOutcome::Unresolved
        } else if rec.independent_evaluator_passed {
            NativeTaskOutcome::Accepted
        } else if rec.outcome == NativeTaskOutcome::Accepted {
            // Defense-in-depth: block self-reported Accepted without independent evaluator
            NativeTaskOutcome::Rejected
        } else {
            rec.outcome
        };

        // Once accepted, duplicate retries cannot add another acceptance; a later failure doesn't erase cost
        let entry = per_task_final
            .entry(rec.task_id.as_str())
            .or_insert(derived_outcome);
        if *entry != NativeTaskOutcome::Accepted {
            *entry = derived_outcome;
        }
    }

    let (
        mut accepted,
        mut rejected,
        mut failed,
        mut timed_out,
        mut cancelled,
        mut unverified,
        mut unsupported,
        mut unresolved,
    ) = (0, 0, 0, 0, 0, 0, 0, 0);

    for &tid in planned_task_ids {
        match per_task_final
            .get(tid)
            .copied()
            .unwrap_or(NativeTaskOutcome::Unverified)
        {
            NativeTaskOutcome::Accepted => accepted += 1,
            NativeTaskOutcome::Rejected => rejected += 1,
            NativeTaskOutcome::Failed => failed += 1,
            NativeTaskOutcome::TimedOut => timed_out += 1,
            NativeTaskOutcome::Cancelled => cancelled += 1,
            NativeTaskOutcome::Unverified => unverified += 1,
            NativeTaskOutcome::Unsupported => unsupported += 1,
            NativeTaskOutcome::Unresolved => unresolved += 1,
        }
    }

    let cost_per_accepted_task = if accepted == 0 {
        CostPerAcceptedResult::UndefinedZeroAccepted {
            known_cost_units: total_known_cost_units,
            unknown_cost_fields,
        }
    } else if unknown_cost_fields > 0 {
        CostPerAcceptedResult::PartialUnknownCost {
            known_cost_units: total_known_cost_units,
            accepted,
            unknown_cost_fields,
        }
    } else {
        CostPerAcceptedResult::ExactFraction {
            known_cost_units: total_known_cost_units,
            accepted,
        }
    };

    let shared_gens_vec: Vec<String> = shared_gens_counted.into_iter().collect();
    let shared_deployment_counted_once = match shared_deployment_generation {
        Some(_) => shared_gens_vec.len() == 1,
        None => shared_gens_vec.is_empty(),
    };

    NativeToolArmSummary {
        cohort,
        arm,
        session_mode: session_mode.into(),
        counterbalanced_order: counterbalanced_order.into(),
        preparation_warmup_ticks,
        distinct_workers_observed: distinct_workers.into_iter().collect(),
        shared_deployment_generation: shared_deployment_generation.map(str::to_string),
        shared_deployment_generations_counted_once: shared_gens_vec,
        shared_deployment_counted_once,
        planned: planned_task_ids.len(),
        accepted,
        rejected,
        failed,
        timed_out,
        cancelled,
        unverified,
        unsupported,
        unresolved,
        state_leak_quarantined_count,
        duplicate_acks_ignored,
        misleading_tool_pass_rejected_by_evaluator: misleading_rejected,
        unrelated_setup_failure_not_credited_as_detection: unrelated_setup_not_credited,
        total_known_cost_units,
        unknown_cost_fields,
        cost_per_accepted_task,
        physical_tasks_per_sec: EvidenceValue::Unsupported {
            reason: "synthetic contract ticks cannot be reported as physical tasks/second".into(),
        },
        comparative_outcome,
        attempt_records: records.to_vec(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeToolsSuiteReport {
    pub evidence_class: EvidenceClass,
    pub external_dependencies_status: EvidenceClass,
    pub required_external_inputs_note: String,
    pub freeze_substitution_rejected: bool,
    pub unisolated_warmup_rejected: bool,
    pub arm_summaries: Vec<NativeToolArmSummary>,
    pub lifecycle_faults: Vec<LifecycleFaultReconciliation>,
    pub performance_repair_gate: PerformanceRepairGateRecord,
    pub authority_disclaimer: String,
}

#[allow(clippy::too_many_arguments)]
fn attempt(
    task_id: &str,
    worker_id: &str,
    attempt_index: u32,
    ack_id: &str,
    tool_pass: bool,
    mcp_ok: bool,
    exit_zero: bool,
    eval_pass: bool,
    unrelated_setup: bool,
    outcome: NativeTaskOutcome,
    ticks: u64,
    native_cost: u64,
    model_cost: u64,
    cleanup_cost: u64,
    eval_cost: EvidenceValue<u64>,
) -> NativeTaskAttemptRecord {
    NativeTaskAttemptRecord {
        task_id: task_id.into(),
        worker_id: worker_id.into(),
        attempt_index,
        ack_id: ack_id.into(),
        tool_pass_reported: tool_pass,
        mcp_ok_reported: mcp_ok,
        process_exit_zero: exit_zero,
        independent_evaluator_passed: eval_pass,
        unrelated_setup_failure: unrelated_setup,
        outcome,
        end_to_end_ticks: ticks,
        worker_native_cost_units: native_cost,
        model_request_cost_units: model_cost,
        cleanup_cost_units: cleanup_cost,
        evaluator_cost_units: eval_cost,
        cross_task_state_reset_verified: true,
    }
}

pub fn run_native_tools_suite() -> Result<NativeToolsSuiteReport, String> {
    let base_freeze = ArmFreezeIdentity {
        task_population_id: "env-lab-6-native-repair-corpus-v1".into(),
        checker_id: "kiln-46-systems-9-protected-checker-v1".into(),
        model_config_id: "pinned-model-envelope-v1".into(),
        base_agent_policy_id: "base-repair-policy-v1".into(),
        underlying_binaries_digest: "sha256-clang-gdb-asan-replay-pinned-v1".into(),
        effective_permissions_id: "restricted-workspace-no-net-v1".into(),
        aggregate_budget_id: "matched-native-repair-budget-v1".into(),
        build_cache_state: "cold-fresh-workspace".into(),
        declared_interface_guidance: "shell-surface-standard-prompt".into(),
    };
    let mut cand_freeze = base_freeze.clone();
    cand_freeze.declared_interface_guidance = "typed-native-mcp-tool-schema-v1".into();
    validate_arm_freeze(&base_freeze, &cand_freeze)?;

    // Negative controls: silent binary substitution and hidden warmup difference rejected
    let mut subst = cand_freeze.clone();
    subst.underlying_binaries_digest = "different-compiler-version".into();
    let freeze_substitution_rejected = validate_arm_freeze(&base_freeze, &subst).is_err();

    let mut warmer = cand_freeze;
    warmer.build_cache_state = "prewarmed-ccache".into();
    let unisolated_warmup_rejected = validate_arm_freeze(&base_freeze, &warmer).is_err();

    let tasks = [
        "repair-null-deref",
        "repair-asan-oob",
        "repair-race-replay",
        "control-false-tool-pass",
        "control-setup-fail",
        "fault-uncertain-cancel",
    ];

    let shell_single_records = vec![
        attempt(
            "repair-null-deref",
            "w1",
            1,
            "sh-1",
            true,
            false,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            20,
            12,
            18,
            2,
            EvidenceValue::Measured(4),
        ),
        // Duplicate ack MUST be ignored
        attempt(
            "repair-null-deref",
            "w1",
            1,
            "sh-1",
            true,
            false,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            20,
            12,
            18,
            2,
            EvidenceValue::Measured(4),
        ),
        attempt(
            "repair-asan-oob",
            "w1",
            1,
            "sh-2a",
            false,
            false,
            false,
            false,
            false,
            NativeTaskOutcome::Failed,
            15,
            10,
            14,
            2,
            EvidenceValue::Measured(3),
        ),
        attempt(
            "repair-asan-oob",
            "w1",
            2,
            "sh-2b",
            true,
            false,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            18,
            11,
            15,
            2,
            EvidenceValue::Measured(4),
        ),
        attempt(
            "repair-race-replay",
            "w1",
            1,
            "sh-3",
            false,
            false,
            false,
            false,
            false,
            NativeTaskOutcome::TimedOut,
            30,
            16,
            20,
            3,
            EvidenceValue::Unknown {
                reason: "evaluator skipped on timeout".into(),
            },
        ),
        // False-success control: tool reports PASS + exit 0, independent evaluator rejects!
        attempt(
            "control-false-tool-pass",
            "w1",
            1,
            "sh-4",
            true,
            true,
            true,
            false,
            false,
            NativeTaskOutcome::Rejected,
            12,
            8,
            10,
            2,
            EvidenceValue::Measured(3),
        ),
        // Unrelated setup failure: stays Unverified, NOT credited as defect detection
        attempt(
            "control-setup-fail",
            "w1",
            1,
            "sh-5",
            false,
            false,
            false,
            false,
            true,
            NativeTaskOutcome::Unverified,
            4,
            2,
            0,
            1,
            EvidenceValue::Unknown {
                reason: "unrelated environment setup error".into(),
            },
        ),
        attempt(
            "fault-uncertain-cancel",
            "w1",
            1,
            "sh-6",
            false,
            false,
            false,
            false,
            false,
            NativeTaskOutcome::Unresolved,
            10,
            5,
            6,
            3,
            EvidenceValue::Unknown {
                reason: "cancellation termination unobserved".into(),
            },
        ),
    ];

    let typed_single_records = vec![
        attempt(
            "repair-null-deref",
            "w1",
            1,
            "ty-1",
            true,
            true,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            16,
            10,
            15,
            2,
            EvidenceValue::Measured(4),
        ),
        attempt(
            "repair-asan-oob",
            "w1",
            1,
            "ty-2",
            true,
            true,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            17,
            10,
            16,
            2,
            EvidenceValue::Measured(4),
        ),
        attempt(
            "repair-race-replay",
            "w1",
            1,
            "ty-3",
            true,
            true,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            22,
            13,
            18,
            2,
            EvidenceValue::Measured(4),
        ),
        // Misleading tool-PASS + MCP OK + exit 0 MUST still be rejected by independent evaluator!
        attempt(
            "control-false-tool-pass",
            "w1",
            1,
            "ty-4",
            true,
            true,
            true,
            false,
            false,
            NativeTaskOutcome::Rejected,
            11,
            7,
            10,
            2,
            EvidenceValue::Measured(3),
        ),
        attempt(
            "control-setup-fail",
            "w1",
            1,
            "ty-5",
            false,
            false,
            false,
            false,
            true,
            NativeTaskOutcome::Unverified,
            4,
            2,
            0,
            1,
            EvidenceValue::Unknown {
                reason: "unrelated environment setup error".into(),
            },
        ),
        attempt(
            "fault-uncertain-cancel",
            "w1",
            1,
            "ty-6",
            false,
            false,
            false,
            false,
            false,
            NativeTaskOutcome::Unresolved,
            9,
            5,
            6,
            3,
            EvidenceValue::Unknown {
                reason: "cancellation termination unobserved".into(),
            },
        ),
    ];

    // Distinct two-worker (w1 + w2) records for TwoWorkersSharedService across BOTH arms
    let assign_two_workers = |src: &[NativeTaskAttemptRecord], prefix: &str| {
        src.iter()
            .enumerate()
            .map(|(i, r)| {
                let mut cloned = r.clone();
                cloned.worker_id = if i % 2 == 0 { "w1" } else { "w2" }.into();
                cloned.ack_id = format!("{prefix}-{}", r.ack_id);
                cloned
            })
            .collect::<Vec<_>>()
    };
    let shell_two_worker_records = assign_two_workers(&shell_single_records, "tw-sh");
    let typed_two_worker_records = assign_two_workers(&typed_single_records, "tw-ty");

    // Cold vs retained session records (explicitly comparing cold vs retained session lifecycle)
    let cold_session_records = vec![
        attempt(
            "repair-null-deref",
            "w1",
            1,
            "cold-1",
            true,
            true,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            18,
            10,
            15,
            2,
            EvidenceValue::Measured(4),
        ),
        attempt(
            "repair-asan-oob",
            "w1",
            1,
            "cold-2",
            true,
            true,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            19,
            11,
            16,
            2,
            EvidenceValue::Measured(4),
        ),
    ];
    let mut retained_session_records = vec![
        attempt(
            "repair-null-deref",
            "w1",
            1,
            "ret-1",
            true,
            true,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            14,
            9,
            15,
            2,
            EvidenceValue::Measured(4),
        ),
        attempt(
            "repair-asan-oob",
            "w1",
            1,
            "ret-2",
            true,
            true,
            true,
            true,
            false,
            NativeTaskOutcome::Accepted,
            15,
            9,
            15,
            2,
            EvidenceValue::Measured(4),
        ),
    ];
    // Exercise cross_task_state_reset_verified guard on a leaked retained-session control:
    // even though independent_evaluator_passed was true, unverified reset quarantines as Unresolved!
    retained_session_records[1].cross_task_state_reset_verified = false;

    // Zero-accepted negative cohort control verifying UndefinedZeroAccepted behavior
    let zero_accepted_records = vec![
        attempt(
            "repair-null-deref",
            "w1",
            1,
            "za-1",
            true,
            true,
            true,
            false,
            false,
            NativeTaskOutcome::Rejected,
            12,
            8,
            9,
            2,
            EvidenceValue::Measured(3),
        ),
        attempt(
            "repair-asan-oob",
            "w2",
            1,
            "za-2",
            false,
            false,
            false,
            false,
            false,
            NativeTaskOutcome::Failed,
            10,
            6,
            8,
            2,
            EvidenceValue::Measured(3),
        ),
    ];

    let arm_summaries = vec![
        summarize_native_tool_arm(
            NativeToolCohortKind::SingleWorkerFresh,
            ToolSurfaceArm::ShellSurface,
            "fresh_session",
            "AB_BA_counterbalanced",
            4,
            None,
            &tasks,
            &shell_single_records,
            ComparativeOutcome::NoImprovement,
        ),
        summarize_native_tool_arm(
            NativeToolCohortKind::SingleWorkerFresh,
            ToolSurfaceArm::TypedNativeToolsSurface,
            "fresh_session",
            "AB_BA_counterbalanced",
            5,
            None,
            &tasks,
            &typed_single_records,
            ComparativeOutcome::Inconclusive,
        ),
        summarize_native_tool_arm(
            NativeToolCohortKind::TwoWorkersSharedService,
            ToolSurfaceArm::ShellSurface,
            "fresh_session_two_workers",
            "AB_BA_counterbalanced",
            6,
            Some("shared-model-deploy-gen-1"),
            &tasks,
            &shell_two_worker_records,
            ComparativeOutcome::NoImprovement,
        ),
        summarize_native_tool_arm(
            NativeToolCohortKind::TwoWorkersSharedService,
            ToolSurfaceArm::TypedNativeToolsSurface,
            "fresh_session_two_workers",
            "AB_BA_counterbalanced",
            6,
            Some("shared-model-deploy-gen-1"),
            &tasks,
            &typed_two_worker_records,
            ComparativeOutcome::Inconclusive,
        ),
        summarize_native_tool_arm(
            NativeToolCohortKind::ColdVsRetainedSession,
            ToolSurfaceArm::TypedNativeToolsSurface,
            "cold_session",
            "AB_BA_counterbalanced",
            5,
            Some("shared-model-deploy-gen-1"),
            &["repair-null-deref", "repair-asan-oob"],
            &cold_session_records,
            ComparativeOutcome::Inconclusive,
        ),
        summarize_native_tool_arm(
            NativeToolCohortKind::ColdVsRetainedSession,
            ToolSurfaceArm::TypedNativeToolsSurface,
            "retained_session_with_reset_guard",
            "AB_BA_counterbalanced",
            2,
            Some("shared-model-deploy-gen-1"),
            &["repair-null-deref", "repair-asan-oob"],
            &retained_session_records,
            ComparativeOutcome::Inconclusive,
        ),
        summarize_native_tool_arm(
            NativeToolCohortKind::ColdVsRetainedSession,
            ToolSurfaceArm::TypedNativeToolsSurface,
            "zero_accepted_control",
            "AB_BA_counterbalanced",
            3,
            Some("shared-model-deploy-gen-1"),
            &["repair-null-deref", "repair-asan-oob"],
            &zero_accepted_records,
            ComparativeOutcome::NoImprovement,
        ),
    ];

    let lifecycle_faults = vec![
        LifecycleFaultReconciliation {
            fault_case: "cancellation_requested_termination_unobserved".into(),
            cancellation_requested: true,
            observed_termination: false,
            released_capacity: false,
            owner_reconciled: false,
            resulting_status: NativeTaskOutcome::Unresolved,
        },
        LifecycleFaultReconciliation {
            fault_case: "dead_debugger_session_observed_and_reconciled".into(),
            cancellation_requested: true,
            observed_termination: true,
            released_capacity: true,
            owner_reconciled: true,
            resulting_status: NativeTaskOutcome::Cancelled,
        },
        LifecycleFaultReconciliation {
            fault_case: "cleanup_failure_holds_capacity_unreleased".into(),
            cancellation_requested: true,
            observed_termination: false,
            released_capacity: false,
            owner_reconciled: false,
            resulting_status: NativeTaskOutcome::Unresolved,
        },
    ];
    for lf in &lifecycle_faults {
        if !lf.is_valid() {
            return Err(format!(
                "lifecycle fault invariant violated in {}",
                lf.fault_case
            ));
        }
    }

    let performance_repair_gate = PerformanceRepairGateRecord {
        task_id: "perf-repair-hot-loop-v1".into(),
        correctness_admitted_before_benchmark: true,
        instrumented_diagnostics_separate_from_scored_timing: true,
        final_eval_separate_from_adaptive_selection: true,
        no_change_control_retained: true,
        raw_scored_ticks_baseline: vec![100, 102, 101, 100, 103],
        raw_scored_ticks_candidate: vec![98, 101, 100, 99, 101],
        physical_speedup_claimed: false,
    };

    Ok(NativeToolsSuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_dependencies_status: EvidenceClass::UnavailableExternalRuntime,
        required_external_inputs_note: "Live Environment Lab #6 native repair corpus, Animus #20 MCP profile, Compiler Lab #228 native conformance, and live model/toolchain hosts are unavailable locally; cohort remains contract-qualified only.".into(),
        freeze_substitution_rejected,
        unisolated_warmup_rejected,
        arm_summaries,
        lifecycle_faults,
        performance_repair_gate,
        authority_disclaimer: "Systems Lab owns comparison/measurement joins only; Animus, Lattice, Kiln, Molten, Inference Lab, and Compiler Lab retain all tool, execution, acceptance, and policy ownership.".into(),
    })
}

impl NativeToolsSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "schema",
                JsonValue::str("systems-lab.issue13.native-tools.v1"),
            ),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_dependencies_status",
                JsonValue::str(self.external_dependencies_status.as_str()),
            ),
            (
                "required_external_inputs_note",
                JsonValue::str(&self.required_external_inputs_note),
            ),
            (
                "freeze_substitution_rejected",
                JsonValue::Bool(self.freeze_substitution_rejected),
            ),
            (
                "unisolated_warmup_rejected",
                JsonValue::Bool(self.unisolated_warmup_rejected),
            ),
            (
                "arm_summaries",
                JsonValue::Array(
                    self.arm_summaries
                        .iter()
                        .map(NativeToolArmSummary::to_json)
                        .collect(),
                ),
            ),
            (
                "lifecycle_faults",
                JsonValue::Array(
                    self.lifecycle_faults
                        .iter()
                        .map(LifecycleFaultReconciliation::to_json)
                        .collect(),
                ),
            ),
            (
                "performance_repair_gate",
                self.performance_repair_gate.to_json(),
            ),
            (
                "authority_disclaimer",
                JsonValue::str(&self.authority_disclaimer),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #13: Shell Access vs Qualified Typed Native Tools\n\n\
             - **Local execution class**: `bounded_contract_harness`\n\
             - **External dependencies** (`environment-lab#6`, `animus#20`, `compiler-lab#228`): `unavailable_external_runtime`\n\
             - **Freeze guards**: silent binary substitution rejected = `true`; unisolated warmup rejected = `true`\n\n\
             ## Cohort Summary\n\n\
             | Cohort | Arm | Accepted/Planned | Rejected | Failed | TimedOut | Unverified | Unresolved | Dup acks ignored | Known cost |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for s in &self.arm_summaries {
            writeln!(
                out,
                "| `{}` | `{}` | {}/{} | {} | {} | {} | {} | {} | {} | {} |",
                s.cohort.as_str(),
                s.arm.as_str(),
                s.accepted,
                s.planned,
                s.rejected,
                s.failed,
                s.timed_out,
                s.unverified,
                s.unresolved,
                s.duplicate_acks_ignored,
                s.total_known_cost_units
            )
            .expect("String write");
        }
        out
    }
}
