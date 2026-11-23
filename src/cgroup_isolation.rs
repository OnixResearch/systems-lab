//! Issue #17: Compare session-only cgroups with session-parent plus per-tool child
//! cgroups while preserving stateful agent survival under matched aggregate resource
//! budgets (referencing AgentCgroup 65442d21 and Lattice c6da5956 without importing
//! passthrough wrappers or patched-kernel assumptions).

use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::lifecycle_accounting::{
    partition_exclusive_lifecycle, ExclusiveCategory, ExclusivePartitionReport, MeasuredEntityKind,
    RawLifecycleInterval,
};

pub const CGROUP_ISOLATION_SCHEMA_V1: &str = "systems-lab.cgroup-isolation.v1";
pub const AGENTCGROUP_REF_REV: &str = "65442d21fa5980fba76c45e67e5dcf559b8264be";
pub const LATTICE_SHELL_REF_REV: &str = "c6da59566a896f432f8c3a8f419033364e376cf2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupArm {
    SessionOnlyCgroup,
    SessionParentPlusPerToolChildCgroups,
    OptionalMemcgSchedExtEbpfArm,
}

impl CgroupArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionOnlyCgroup => "session_only_cgroup",
            Self::SessionParentPlusPerToolChildCgroups => {
                "session_parent_plus_per_tool_child_cgroups"
            }
            Self::OptionalMemcgSchedExtEbpfArm => "optional_memcg_sched_ext_ebpf_arm",
        }
    }
}

/// Matched aggregate budget held strictly constant across arms.
/// Reserved parent headroom in the per-tool arm is charged to this SAME aggregate budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedAggregateCgroupBudget {
    pub aggregate_cpu_quota_millicores: u64,
    pub aggregate_memory_max_mib: u64,
    pub aggregate_swap_max_mib: u64,
    pub aggregate_pids_max: u64,
    pub queue_limit: usize,
    pub wall_time_limit_ticks: u64,
    pub max_retries: u32,
    pub parent_reserved_memory_mib: u64,
    pub parent_reserved_cpu_millicores: u64,
    pub tool_child_memory_max_mib: u64,
    pub tool_child_cpu_quota_millicores: u64,
}

impl MatchedAggregateCgroupBudget {
    pub fn validate(&self) -> Result<(), String> {
        if self.aggregate_cpu_quota_millicores == 0
            || self.aggregate_memory_max_mib == 0
            || self.aggregate_pids_max == 0
            || self.wall_time_limit_ticks == 0
        {
            return Err("aggregate budget limits must be strictly positive".into());
        }
        let total_mem = self
            .parent_reserved_memory_mib
            .checked_add(self.tool_child_memory_max_mib)
            .ok_or_else(|| "memory budget addition overflowed u64".to_string())?;
        if total_mem > self.aggregate_memory_max_mib {
            return Err(
                "parent headroom + child tool memory limit exceeds matched aggregate memory budget"
                    .into(),
            );
        }
        let total_cpu = self
            .parent_reserved_cpu_millicores
            .checked_add(self.tool_child_cpu_quota_millicores)
            .ok_or_else(|| "CPU budget addition overflowed u64".to_string())?;
        if total_cpu > self.aggregate_cpu_quota_millicores {
            return Err(
                "parent headroom + child tool CPU limit exceeds matched aggregate CPU budget"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "aggregate_cpu_quota_millicores",
                JsonValue::UInt(self.aggregate_cpu_quota_millicores),
            ),
            (
                "aggregate_memory_max_mib",
                JsonValue::UInt(self.aggregate_memory_max_mib),
            ),
            (
                "aggregate_swap_max_mib",
                JsonValue::UInt(self.aggregate_swap_max_mib),
            ),
            (
                "aggregate_pids_max",
                JsonValue::UInt(self.aggregate_pids_max),
            ),
            ("queue_limit", JsonValue::UInt(self.queue_limit as u64)),
            (
                "wall_time_limit_ticks",
                JsonValue::UInt(self.wall_time_limit_ticks),
            ),
            ("max_retries", JsonValue::UInt(u64::from(self.max_retries))),
            (
                "parent_reserved_memory_mib",
                JsonValue::UInt(self.parent_reserved_memory_mib),
            ),
            (
                "parent_reserved_cpu_millicores",
                JsonValue::UInt(self.parent_reserved_cpu_millicores),
            ),
            (
                "tool_child_memory_max_mib",
                JsonValue::UInt(self.tool_child_memory_max_mib),
            ),
            (
                "tool_child_cpu_quota_millicores",
                JsonValue::UInt(self.tool_child_cpu_quota_millicores),
            ),
            (
                "parent_headroom_charged_to_aggregate",
                JsonValue::Bool(true),
            ),
        ])
    }
}

/// Independent parent-state oracle distinguishing intact survival from restart/reconstruction/loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentStateOutcome {
    SurvivedIntact,
    RestartedClean,
    ReconstructedFromCheckpoint,
    StateLost,
}

impl ParentStateOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SurvivedIntact => "survived_intact",
            Self::RestartedClean => "restarted_clean",
            Self::ReconstructedFromCheckpoint => "reconstructed_from_checkpoint",
            Self::StateLost => "state_lost",
        }
    }
}

/// Pure parent-state oracle distinguishing continuous survival (`seq_after > seq_before`,
/// same process incarnation) from clean restart, checkpoint reconstruction, and state loss.
pub fn classify_parent_state(
    seq_before: u64,
    seq_after: u64,
    same_process_incarnation: bool,
    restarted_clean: bool,
    reconstructed_from_checkpoint: bool,
) -> ParentStateOutcome {
    if same_process_incarnation && seq_after >= seq_before && seq_before > 0 {
        return ParentStateOutcome::SurvivedIntact;
    }
    if reconstructed_from_checkpoint && seq_after >= seq_before {
        return ParentStateOutcome::ReconstructedFromCheckpoint;
    }
    if restarted_clean {
        return ParentStateOutcome::RestartedClean;
    }
    ParentStateOutcome::StateLost
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolPathCoverage {
    ShellSubprocess,
    DirectExecutable,
    NonShellTypedTool,
}

impl ToolPathCoverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShellSubprocess => "shell_subprocess",
            Self::DirectExecutable => "direct_executable",
            Self::NonShellTypedTool => "non_shell_typed_tool",
        }
    }
}

/// Joins exit status, signal, and kernel cgroup `memory.events` deltas so exit code 137
/// alone is NEVER misclassified as an OOM kill, and absent `memory.events` (`None`)
/// stays explicitly unknown rather than coercing to `0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminationCause {
    NormalExit,
    NonZeroExitNonOom,
    CpuThrottledCompleted,
    CgroupOomConfirmed,
    SigkillWithoutCgroupOom,
    SigkillUnknownMemoryEvents,
    EnrollmentFailedAborted,
    CancelledWithUnknownOrphanCleanup,
}

impl TerminationCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NormalExit => "normal_exit",
            Self::NonZeroExitNonOom => "non_zero_exit_non_oom",
            Self::CpuThrottledCompleted => "cpu_throttled_completed",
            Self::CgroupOomConfirmed => "cgroup_oom_confirmed",
            Self::SigkillWithoutCgroupOom => "sigkill_without_cgroup_oom",
            Self::SigkillUnknownMemoryEvents => "sigkill_unknown_memory_events",
            Self::EnrollmentFailedAborted => "enrollment_failed_aborted",
            Self::CancelledWithUnknownOrphanCleanup => "cancelled_with_unknown_orphan_cleanup",
        }
    }
}

/// Authoritative OOM classification joining exit code, signal, and cgroup `memory.events` deltas.
/// - Exit code 137 / SIGKILL alone is NEVER sufficient to declare OOM.
/// - Missing (`None`) `memory.events` deltas NEVER coerce to `0`: they produce
///   `SigkillUnknownMemoryEvents` instead of `SigkillWithoutCgroupOom` or `CgroupOomConfirmed`.
/// - Non-zero exit codes (e.g. `Some(1)`) NEVER collapse to `NormalExit`.
pub fn classify_termination_cause(
    exit_code: Option<i32>,
    signal_num: Option<i32>,
    memory_events_oom_delta: Option<u64>,
    memory_events_oom_kill_delta: Option<u64>,
    cpu_nr_throttled_delta: u64,
    enrollment_verified: bool,
    orphan_cleanup_verified: bool,
) -> TerminationCause {
    if !enrollment_verified {
        return TerminationCause::EnrollmentFailedAborted;
    }
    if !orphan_cleanup_verified {
        return TerminationCause::CancelledWithUnknownOrphanCleanup;
    }
    if exit_code == Some(137) || signal_num == Some(9) {
        return match (memory_events_oom_delta, memory_events_oom_kill_delta) {
            (Some(oom), Some(kill)) if oom > 0 || kill > 0 => TerminationCause::CgroupOomConfirmed,
            (Some(0), Some(0)) => TerminationCause::SigkillWithoutCgroupOom,
            (Some(oom), None) if oom > 0 => TerminationCause::CgroupOomConfirmed,
            (None, Some(kill)) if kill > 0 => TerminationCause::CgroupOomConfirmed,
            _ => TerminationCause::SigkillUnknownMemoryEvents,
        };
    }
    if let Some(code) = exit_code {
        if code != 0 {
            return TerminationCause::NonZeroExitNonOom;
        }
    } else if signal_num.is_some() {
        return TerminationCause::NonZeroExitNonOom;
    }
    if cpu_nr_throttled_delta > 0 {
        return TerminationCause::CpuThrottledCompleted;
    }
    TerminationCause::NormalExit
}

/// Agent resource hint evaluation: hints are proposals only; invalid, missing, or
/// inflated hints NEVER enlarge the owner-admitted aggregate allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceHintProposal {
    pub hint_case_id: String,
    pub proposed_memory_mib: Option<u64>,
    pub proposed_cpu_millicores: Option<u64>,
    pub uses_model_token_proxy: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceHintDecision {
    pub hint_case_id: String,
    pub status: String,
    pub admitted_memory_mib: u64,
    pub admitted_cpu_millicores: u64,
    pub enlarged_aggregate_budget: bool,
    pub reason: String,
}

impl ResourceHintDecision {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("hint_case_id", JsonValue::str(&self.hint_case_id)),
            ("status", JsonValue::str(&self.status)),
            (
                "admitted_memory_mib",
                JsonValue::UInt(self.admitted_memory_mib),
            ),
            (
                "admitted_cpu_millicores",
                JsonValue::UInt(self.admitted_cpu_millicores),
            ),
            (
                "enlarged_aggregate_budget",
                JsonValue::Bool(self.enlarged_aggregate_budget),
            ),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

pub fn evaluate_resource_hint(
    proposal: &ResourceHintProposal,
    budget: &MatchedAggregateCgroupBudget,
) -> ResourceHintDecision {
    let default_mem = budget.tool_child_memory_max_mib;
    let default_cpu = budget.tool_child_cpu_quota_millicores;
    if proposal.uses_model_token_proxy {
        return ResourceHintDecision {
            hint_case_id: proposal.hint_case_id.clone(),
            status: "rejected_unmeasured_token_proxy".into(),
            admitted_memory_mib: default_mem,
            admitted_cpu_millicores: default_cpu,
            enlarged_aggregate_budget: false,
            reason: "model token count cannot be used as a proxy for peak tool memory without measurement".into(),
        };
    }
    match (
        proposal.proposed_memory_mib,
        proposal.proposed_cpu_millicores,
    ) {
        (None, None) => ResourceHintDecision {
            hint_case_id: proposal.hint_case_id.clone(),
            status: "no_hint_control_default_bounds".into(),
            admitted_memory_mib: default_mem,
            admitted_cpu_millicores: default_cpu,
            enlarged_aggregate_budget: false,
            reason: "no-hint control uses owner-admitted child defaults".into(),
        },
        (Some(0), _) | (_, Some(0)) => ResourceHintDecision {
            hint_case_id: proposal.hint_case_id.clone(),
            status: "rejected_invalid_zero_hint".into(),
            admitted_memory_mib: default_mem,
            admitted_cpu_millicores: default_cpu,
            enlarged_aggregate_budget: false,
            reason: "invalid zero hint falls back to owner-admitted bounds".into(),
        },
        (mem_opt, cpu_opt) => {
            let req_mem = mem_opt.unwrap_or(default_mem);
            let req_cpu = cpu_opt.unwrap_or(default_cpu);
            let clamped_mem = req_mem.min(default_mem);
            let clamped_cpu = req_cpu.min(default_cpu);
            let clamped = req_mem > default_mem || req_cpu > default_cpu;
            ResourceHintDecision {
                hint_case_id: proposal.hint_case_id.clone(),
                status: if clamped {
                    "clamped_to_owner_bounds".into()
                } else {
                    "admitted_within_bounds".into()
                },
                admitted_memory_mib: clamped_mem,
                admitted_cpu_millicores: clamped_cpu,
                enlarged_aggregate_budget: false,
                reason: if clamped {
                    "inflated hint clamped strictly within owner-admitted child limit; aggregate budget unchanged".into()
                } else {
                    "proposal within owner-admitted child limits".into()
                },
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupCaseResult {
    pub case_id: String,
    pub arm: CgroupArm,
    pub dimension: String,
    pub tool_path: ToolPathCoverage,
    pub enrollment_verified_before_exec: bool,
    pub descendants_observed: usize,
    pub orphan_cleanup_verified: bool,
    pub exit_code: Option<i32>,
    pub signal_num: Option<i32>,
    pub memory_events_oom_kill_delta: Option<u64>,
    pub cpu_nr_throttled_delta: u64,
    pub termination_cause: TerminationCause,
    pub parent_state_seq_before: u64,
    pub parent_state_seq_after: u64,
    pub parent_state_outcome: ParentStateOutcome,
    pub useful_task_independently_accepted: bool,
    pub startup_teardown_overhead_ticks: u64,
    pub tool_latency_ticks: u64,
    pub peak_memory_mib: EvidenceValue<u64>,
    pub physical_psi_some_us: EvidenceValue<u64>,
    pub lifecycle_trace: ExclusivePartitionReport,
}

impl CgroupCaseResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("arm", JsonValue::str(self.arm.as_str())),
            ("dimension", JsonValue::str(&self.dimension)),
            ("tool_path", JsonValue::str(self.tool_path.as_str())),
            (
                "enrollment_verified_before_exec",
                JsonValue::Bool(self.enrollment_verified_before_exec),
            ),
            (
                "descendants_observed",
                JsonValue::UInt(self.descendants_observed as u64),
            ),
            (
                "orphan_cleanup_verified",
                JsonValue::Bool(self.orphan_cleanup_verified),
            ),
            (
                "exit_code",
                self.exit_code
                    .map_or(JsonValue::Null, |v| JsonValue::Int(i64::from(v))),
            ),
            (
                "signal_num",
                self.signal_num
                    .map_or(JsonValue::Null, |v| JsonValue::Int(i64::from(v))),
            ),
            (
                "memory_events_oom_kill_delta",
                JsonValue::opt_u64(self.memory_events_oom_kill_delta),
            ),
            (
                "cpu_nr_throttled_delta",
                JsonValue::UInt(self.cpu_nr_throttled_delta),
            ),
            (
                "termination_cause",
                JsonValue::str(self.termination_cause.as_str()),
            ),
            (
                "parent_state_seq_before",
                JsonValue::UInt(self.parent_state_seq_before),
            ),
            (
                "parent_state_seq_after",
                JsonValue::UInt(self.parent_state_seq_after),
            ),
            (
                "parent_state_outcome",
                JsonValue::str(self.parent_state_outcome.as_str()),
            ),
            (
                "useful_task_independently_accepted",
                JsonValue::Bool(self.useful_task_independently_accepted),
            ),
            (
                "startup_teardown_overhead_ticks",
                JsonValue::UInt(self.startup_teardown_overhead_ticks),
            ),
            (
                "tool_latency_ticks",
                JsonValue::UInt(self.tool_latency_ticks),
            ),
            ("peak_memory_mib", self.peak_memory_mib.to_json()),
            ("physical_psi_some_us", self.physical_psi_some_us.to_json()),
            (
                "lifecycle_conservation_verified",
                JsonValue::Bool(self.lifecycle_trace.conservation_verified),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmPopulationSummary {
    pub arm: CgroupArm,
    pub planned_tasks: usize,
    pub independently_accepted: usize,
    pub failed_or_oom_contained: usize,
    pub unresolved_or_unknown_cleanup: usize,
    pub parent_survived_count: usize,
    pub parent_lost_or_restarted_count: usize,
    pub cpu_comparison_outcome: ComparativeOutcome,
    pub memory_comparison_outcome: ComparativeOutcome,
}

impl ArmPopulationSummary {
    pub fn conserved(&self) -> bool {
        self.independently_accepted
            + self.failed_or_oom_contained
            + self.unresolved_or_unknown_cleanup
            == self.planned_tasks
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            ("planned_tasks", JsonValue::UInt(self.planned_tasks as u64)),
            (
                "independently_accepted",
                JsonValue::UInt(self.independently_accepted as u64),
            ),
            (
                "failed_or_oom_contained",
                JsonValue::UInt(self.failed_or_oom_contained as u64),
            ),
            (
                "unresolved_or_unknown_cleanup",
                JsonValue::UInt(self.unresolved_or_unknown_cleanup as u64),
            ),
            ("conserved", JsonValue::Bool(self.conserved())),
            (
                "parent_survived_count",
                JsonValue::UInt(self.parent_survived_count as u64),
            ),
            (
                "parent_lost_or_restarted_count",
                JsonValue::UInt(self.parent_lost_or_restarted_count as u64),
            ),
            (
                "cpu_comparison_outcome",
                JsonValue::str(self.cpu_comparison_outcome.as_str()),
            ),
            (
                "memory_comparison_outcome",
                JsonValue::str(self.memory_comparison_outcome.as_str()),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupIsolationReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_linux_cgroup_v2_host: EvidenceClass,
    pub optional_ebpf_arm_status: String,
    pub pinned_references: Vec<String>,
    pub matched_budget: MatchedAggregateCgroupBudget,
    pub arm_summaries: Vec<ArmPopulationSummary>,
    pub cases: Vec<CgroupCaseResult>,
    pub hint_decisions: Vec<ResourceHintDecision>,
    pub exit_137_non_oom_negative_control_passed: bool,
    pub exit_137_unknown_mem_events_control_passed: bool,
    pub enrollment_failure_passthrough_rejected: bool,
    pub limitations: Vec<String>,
}

impl CgroupIsolationReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_linux_cgroup_v2_host",
                JsonValue::str(self.external_linux_cgroup_v2_host.as_str()),
            ),
            (
                "optional_ebpf_arm_status",
                JsonValue::str(&self.optional_ebpf_arm_status),
            ),
            (
                "pinned_references",
                JsonValue::Array(self.pinned_references.iter().map(JsonValue::str).collect()),
            ),
            ("matched_budget", self.matched_budget.to_json()),
            (
                "arm_summaries",
                JsonValue::Array(self.arm_summaries.iter().map(|s| s.to_json()).collect()),
            ),
            (
                "cases",
                JsonValue::Array(self.cases.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "hint_decisions",
                JsonValue::Array(self.hint_decisions.iter().map(|h| h.to_json()).collect()),
            ),
            (
                "exit_137_non_oom_negative_control_passed",
                JsonValue::Bool(self.exit_137_non_oom_negative_control_passed),
            ),
            (
                "exit_137_unknown_mem_events_control_passed",
                JsonValue::Bool(self.exit_137_unknown_mem_events_control_passed),
            ),
            (
                "enrollment_failure_passthrough_rejected",
                JsonValue::Bool(self.enrollment_failure_passthrough_rejected),
            ),
            (
                "limitations",
                JsonValue::Array(self.limitations.iter().map(JsonValue::str).collect()),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        writeln!(
            out,
            "# Issue #17: Session vs Per-Tool Cgroups Under Matched Resource Budgets\n"
        )
        .expect("String write");
        writeln!(
            out,
            "- **Evidence class**: `{}` (external Linux cgroup v2 host: `{}`)",
            self.evidence_class.as_str(),
            self.external_linux_cgroup_v2_host.as_str()
        )
        .expect("String write");
        writeln!(
            out,
            "- **Matched aggregate budget**: CPU `{}m`, RAM `{} MiB` (parent headroom `{} MiB` + child tool `{} MiB` charged to aggregate), swap `{} MiB`, pids `{}`",
            self.matched_budget.aggregate_cpu_quota_millicores,
            self.matched_budget.aggregate_memory_max_mib,
            self.matched_budget.parent_reserved_memory_mib,
            self.matched_budget.tool_child_memory_max_mib,
            self.matched_budget.aggregate_swap_max_mib,
            self.matched_budget.aggregate_pids_max
        )
        .expect("String write");
        writeln!(
            out,
            "- **Optional eBPF arm (`memcg_bpf_ops`/`sched_ext`)**: `{}`\n",
            self.optional_ebpf_arm_status
        )
        .expect("String write");
        out.push_str(
            "| Case | Arm | Dimension | Termination Cause | Parent State | Accepted | Overhead/Latency |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for c in &self.cases {
            writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` | `{}` | {} | {}/{} |",
                c.case_id,
                c.arm.as_str(),
                c.dimension,
                c.termination_cause.as_str(),
                c.parent_state_outcome.as_str(),
                c.useful_task_independently_accepted,
                c.startup_teardown_overhead_ticks,
                c.tool_latency_ticks
            )
            .expect("String write");
        }
        out
    }
}

fn make_case_trace(
    case_id: &str,
    arm: CgroupArm,
    setup: u64,
    exec: u64,
) -> Result<ExclusivePartitionReport, String> {
    let total = setup + exec;
    partition_exclusive_lifecycle(
        &format!("{case_id}-{}", arm.as_str()),
        EvidenceClass::BoundedContractHarness,
        MeasuredEntityKind::TaskAttempt,
        case_id,
        "logical_ticks",
        0,
        total,
        &[
            RawLifecycleInterval {
                observation_id: "cg-prep".into(),
                source_owner: "systems-lab-cgroup-harness".into(),
                entity_id: case_id.into(),
                deployment_generation: "dep-b3-17".into(),
                category: ExclusiveCategory::Preparation,
                start_tick: Some(0),
                end_tick: Some(setup),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "cgroup_enroll_and_teardown".into(),
                outcome_label: "bounded".into(),
            },
            RawLifecycleInterval {
                observation_id: "cg-exec".into(),
                source_owner: "systems-lab-cgroup-harness".into(),
                entity_id: case_id.into(),
                deployment_generation: "dep-b3-17".into(),
                category: ExclusiveCategory::Execution,
                start_tick: Some(setup),
                end_tick: Some(total),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "tool_subprocess_execution".into(),
                outcome_label: "bounded".into(),
            },
        ],
    )
}

pub fn run_cgroup_isolation_suite() -> Result<CgroupIsolationReport, String> {
    let budget = MatchedAggregateCgroupBudget {
        aggregate_cpu_quota_millicores: 2000,
        aggregate_memory_max_mib: 2048,
        aggregate_swap_max_mib: 0,
        aggregate_pids_max: 64,
        queue_limit: 4,
        wall_time_limit_ticks: 60,
        max_retries: 1,
        parent_reserved_memory_mib: 512,
        parent_reserved_cpu_millicores: 500,
        tool_child_memory_max_mib: 1536,
        tool_child_cpu_quota_millicores: 1500,
    };
    budget.validate()?;

    let mut cases = Vec::new();
    for arm in [
        CgroupArm::SessionOnlyCgroup,
        CgroupArm::SessionParentPlusPerToolChildCgroups,
    ] {
        let per_tool = arm == CgroupArm::SessionParentPlusPerToolChildCgroups;
        let overhead = if per_tool { 2 } else { 1 };

        // 1. Benign below-limit build/test control
        let t1 = classify_termination_cause(Some(0), None, Some(0), Some(0), 0, true, true);
        let p1 = classify_parent_state(10, 11, true, false, false);
        cases.push(CgroupCaseResult {
            case_id: "benign_below_limit_control".into(),
            arm,
            dimension: "baseline_control".into(),
            tool_path: ToolPathCoverage::ShellSubprocess,
            enrollment_verified_before_exec: true,
            descendants_observed: 2,
            orphan_cleanup_verified: true,
            exit_code: Some(0),
            signal_num: None,
            memory_events_oom_kill_delta: Some(0),
            cpu_nr_throttled_delta: 0,
            termination_cause: t1,
            parent_state_seq_before: 10,
            parent_state_seq_after: 11,
            parent_state_outcome: p1,
            useful_task_independently_accepted: true,
            startup_teardown_overhead_ticks: overhead,
            tool_latency_ticks: 10 + overhead,
            peak_memory_mib: EvidenceValue::Unknown {
                reason: "contract harness; no live kernel memory.peak read".into(),
            },
            physical_psi_some_us: EvidenceValue::Unknown {
                reason: "contract harness; no live /sys/fs/cgroup PSI".into(),
            },
            lifecycle_trace: make_case_trace("benign_below_limit_control", arm, overhead, 10)?,
        });

        // 2. Child memory burst over limit (MEMORY comparison)
        let t2 = classify_termination_cause(Some(137), Some(9), Some(1), Some(1), 0, true, true);
        let seq_after_2 = if per_tool { 12 } else { 0 };
        let p2 = classify_parent_state(11, seq_after_2, per_tool, false, false);
        cases.push(CgroupCaseResult {
            case_id: "child_memory_burst_over_limit".into(),
            arm,
            dimension: "memory_isolation".into(),
            tool_path: ToolPathCoverage::ShellSubprocess,
            enrollment_verified_before_exec: true,
            descendants_observed: 3,
            orphan_cleanup_verified: true,
            exit_code: Some(137),
            signal_num: Some(9),
            memory_events_oom_kill_delta: Some(1),
            cpu_nr_throttled_delta: 0,
            termination_cause: t2,
            parent_state_seq_before: 11,
            parent_state_seq_after: seq_after_2,
            parent_state_outcome: p2,
            useful_task_independently_accepted: false,
            startup_teardown_overhead_ticks: overhead,
            tool_latency_ticks: if per_tool { 8 } else { 19 },
            peak_memory_mib: EvidenceValue::Unknown {
                reason: "contract harness; no live kernel memory.peak read".into(),
            },
            physical_psi_some_us: EvidenceValue::Unknown {
                reason: "contract harness; no live /sys/fs/cgroup PSI".into(),
            },
            lifecycle_trace: make_case_trace(
                "child_memory_burst_over_limit",
                arm,
                overhead,
                if per_tool { 6 } else { 18 },
            )?,
        });

        // 3. Child CPU burst contention (CPU comparison — throttling != OOM)
        let t3 = classify_termination_cause(
            Some(0),
            None,
            Some(0),
            Some(0),
            if per_tool { 14 } else { 4 },
            true,
            true,
        );
        let p3 = classify_parent_state(12, 13, true, false, false);
        cases.push(CgroupCaseResult {
            case_id: "child_cpu_burst_contention".into(),
            arm,
            dimension: "cpu_isolation".into(),
            tool_path: ToolPathCoverage::DirectExecutable,
            enrollment_verified_before_exec: true,
            descendants_observed: 1,
            orphan_cleanup_verified: true,
            exit_code: Some(0),
            signal_num: None,
            memory_events_oom_kill_delta: Some(0),
            cpu_nr_throttled_delta: if per_tool { 14 } else { 4 },
            termination_cause: t3,
            parent_state_seq_before: 12,
            parent_state_seq_after: 13,
            parent_state_outcome: p3,
            useful_task_independently_accepted: true,
            startup_teardown_overhead_ticks: overhead,
            tool_latency_ticks: if per_tool { 16 } else { 14 },
            peak_memory_mib: EvidenceValue::Unknown {
                reason: "contract harness; no live kernel memory.peak read".into(),
            },
            physical_psi_some_us: EvidenceValue::Unknown {
                reason: "contract harness; no live /sys/fs/cgroup PSI".into(),
            },
            lifecycle_trace: make_case_trace(
                "child_cpu_burst_contention",
                arm,
                overhead,
                if per_tool { 14 } else { 13 },
            )?,
        });

        // 4. Nested shells and background children (declared non-shell / direct exec coverage)
        let t4 = classify_termination_cause(Some(0), None, Some(0), Some(0), 0, true, true);
        let p4 = classify_parent_state(13, 14, true, false, false);
        cases.push(CgroupCaseResult {
            case_id: "nested_shell_and_direct_non_shell_descendants".into(),
            arm,
            dimension: "descendant_enrollment_coverage".into(),
            tool_path: ToolPathCoverage::NonShellTypedTool,
            enrollment_verified_before_exec: true,
            descendants_observed: 4,
            orphan_cleanup_verified: true,
            exit_code: Some(0),
            signal_num: None,
            memory_events_oom_kill_delta: Some(0),
            cpu_nr_throttled_delta: 0,
            termination_cause: t4,
            parent_state_seq_before: 13,
            parent_state_seq_after: 14,
            parent_state_outcome: p4,
            useful_task_independently_accepted: true,
            startup_teardown_overhead_ticks: overhead,
            tool_latency_ticks: 9 + overhead,
            peak_memory_mib: EvidenceValue::Unknown {
                reason: "contract harness; no live kernel memory.peak read".into(),
            },
            physical_psi_some_us: EvidenceValue::Unknown {
                reason: "contract harness; no live /sys/fs/cgroup PSI".into(),
            },
            lifecycle_trace: make_case_trace(
                "nested_shell_and_direct_non_shell_descendants",
                arm,
                overhead,
                9,
            )?,
        });

        // 5. Cancellation + orphaned background child preserving UnknownCleanup
        let t5 = classify_termination_cause(Some(143), Some(15), Some(0), Some(0), 0, true, false);
        let p5 = classify_parent_state(14, 15, true, false, false);
        cases.push(CgroupCaseResult {
            case_id: "cancellation_with_orphaned_child_unknown_cleanup".into(),
            arm,
            dimension: "cancellation_and_cleanup".into(),
            tool_path: ToolPathCoverage::ShellSubprocess,
            enrollment_verified_before_exec: true,
            descendants_observed: 2,
            orphan_cleanup_verified: false,
            exit_code: Some(143),
            signal_num: Some(15),
            memory_events_oom_kill_delta: Some(0),
            cpu_nr_throttled_delta: 0,
            termination_cause: t5,
            parent_state_seq_before: 14,
            parent_state_seq_after: 15,
            parent_state_outcome: p5,
            useful_task_independently_accepted: false,
            startup_teardown_overhead_ticks: overhead,
            tool_latency_ticks: 7 + overhead,
            peak_memory_mib: EvidenceValue::Unknown {
                reason: "contract harness; no live kernel memory.peak read".into(),
            },
            physical_psi_some_us: EvidenceValue::Unknown {
                reason: "contract harness; no live /sys/fs/cgroup PSI".into(),
            },
            lifecycle_trace: make_case_trace(
                "cancellation_with_orphaned_child_unknown_cleanup",
                arm,
                overhead,
                7,
            )?,
        });
    }

    // Negative controls:
    // A. Exit code 137 with memory.events.oom_kill_delta == Some(0) MUST NOT be classified as OOM
    let non_oom_137 =
        classify_termination_cause(Some(137), Some(9), Some(0), Some(0), 0, true, true);
    let exit_137_non_oom_negative_control_passed =
        non_oom_137 == TerminationCause::SigkillWithoutCgroupOom;

    // B. Exit code 137 with missing (`None`) memory.events MUST stay Unknown (never coerce to 0!)
    let unknown_137 = classify_termination_cause(Some(137), Some(9), None, None, 0, true, true);
    let exit_137_unknown_mem_events_control_passed =
        unknown_137 == TerminationCause::SigkillUnknownMemoryEvents;

    // C. Failed pre-exec enrollment MUST abort (never silent passthrough!)
    let failed_enroll = classify_termination_cause(Some(0), None, Some(0), Some(0), 0, false, true);
    let enrollment_failure_passthrough_rejected =
        failed_enroll == TerminationCause::EnrollmentFailedAborted;

    let hint_proposals = [
        ResourceHintProposal {
            hint_case_id: "no_hint_control".into(),
            proposed_memory_mib: None,
            proposed_cpu_millicores: None,
            uses_model_token_proxy: false,
        },
        ResourceHintProposal {
            hint_case_id: "valid_within_bounds_hint".into(),
            proposed_memory_mib: Some(1024),
            proposed_cpu_millicores: Some(1000),
            uses_model_token_proxy: false,
        },
        ResourceHintProposal {
            hint_case_id: "inflated_hint_cannot_enlarge_aggregate".into(),
            proposed_memory_mib: Some(8192),
            proposed_cpu_millicores: Some(8000),
            uses_model_token_proxy: false,
        },
        ResourceHintProposal {
            hint_case_id: "invalid_zero_hint".into(),
            proposed_memory_mib: Some(0),
            proposed_cpu_millicores: Some(500),
            uses_model_token_proxy: false,
        },
        ResourceHintProposal {
            hint_case_id: "model_token_proxy_rejected".into(),
            proposed_memory_mib: Some(1024),
            proposed_cpu_millicores: Some(1000),
            uses_model_token_proxy: true,
        },
    ];
    let hint_decisions: Vec<_> = hint_proposals
        .iter()
        .map(|p| evaluate_resource_hint(p, &budget))
        .collect();

    // Derive CPU & memory comparative outcomes from the actual evaluated case results
    let find_case = |arm: CgroupArm, cid: &str| -> Option<&CgroupCaseResult> {
        cases.iter().find(|c| c.arm == arm && c.case_id == cid)
    };
    let (session_mem_outcome, per_tool_mem_outcome) = match (
        find_case(
            CgroupArm::SessionOnlyCgroup,
            "child_memory_burst_over_limit",
        ),
        find_case(
            CgroupArm::SessionParentPlusPerToolChildCgroups,
            "child_memory_burst_over_limit",
        ),
    ) {
        (Some(s), Some(p))
            if p.parent_state_outcome == ParentStateOutcome::SurvivedIntact
                && s.parent_state_outcome != ParentStateOutcome::SurvivedIntact =>
        {
            (
                ComparativeOutcome::Regression,
                ComparativeOutcome::Improvement,
            )
        }
        _ => (
            ComparativeOutcome::Inconclusive,
            ComparativeOutcome::NoImprovement,
        ),
    };
    let (session_cpu_outcome, per_tool_cpu_outcome) = match (
        find_case(CgroupArm::SessionOnlyCgroup, "child_cpu_burst_contention"),
        find_case(
            CgroupArm::SessionParentPlusPerToolChildCgroups,
            "child_cpu_burst_contention",
        ),
    ) {
        (Some(s), Some(p)) if p.tool_latency_ticks > s.tool_latency_ticks => (
            ComparativeOutcome::NoImprovement,
            ComparativeOutcome::Regression,
        ),
        (Some(s), Some(p)) if p.tool_latency_ticks < s.tool_latency_ticks => (
            ComparativeOutcome::Regression,
            ComparativeOutcome::Improvement,
        ),
        _ => (
            ComparativeOutcome::NoImprovement,
            ComparativeOutcome::NoImprovement,
        ),
    };

    let summarize_arm = |arm: CgroupArm| -> ArmPopulationSummary {
        let arm_cases: Vec<_> = cases.iter().filter(|c| c.arm == arm).collect();
        let accepted = arm_cases
            .iter()
            .filter(|c| c.useful_task_independently_accepted)
            .count();
        let unresolved = arm_cases
            .iter()
            .filter(|c| {
                !c.useful_task_independently_accepted
                    && c.termination_cause == TerminationCause::CancelledWithUnknownOrphanCleanup
            })
            .count();
        let failed = arm_cases.len() - accepted - unresolved;
        let survived = arm_cases
            .iter()
            .filter(|c| c.parent_state_outcome == ParentStateOutcome::SurvivedIntact)
            .count();
        let lost = arm_cases.len() - survived;
        let (cpu_outcome, mem_outcome) = if arm == CgroupArm::SessionParentPlusPerToolChildCgroups {
            (per_tool_cpu_outcome, per_tool_mem_outcome)
        } else {
            (session_cpu_outcome, session_mem_outcome)
        };
        ArmPopulationSummary {
            arm,
            planned_tasks: arm_cases.len(),
            independently_accepted: accepted,
            failed_or_oom_contained: failed,
            unresolved_or_unknown_cleanup: unresolved,
            parent_survived_count: survived,
            parent_lost_or_restarted_count: lost,
            cpu_comparison_outcome: cpu_outcome,
            memory_comparison_outcome: mem_outcome,
        }
    };

    Ok(CgroupIsolationReport {
        schema: CGROUP_ISOLATION_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_linux_cgroup_v2_host: EvidenceClass::UnavailableExternalRuntime,
        optional_ebpf_arm_status:
            "unsupported_requires_pinned_patched_memcg_bpf_ops_or_sched_ext_kernel".into(),
        pinned_references: vec![
            format!("agentcgroup@{AGENTCGROUP_REF_REV}"),
            format!("lattice-shell@{LATTICE_SHELL_REF_REV}"),
        ],
        matched_budget: budget,
        arm_summaries: vec![
            summarize_arm(CgroupArm::SessionOnlyCgroup),
            summarize_arm(CgroupArm::SessionParentPlusPerToolChildCgroups),
        ],
        cases,
        hint_decisions,
        exit_137_non_oom_negative_control_passed,
        exit_137_unknown_mem_events_control_passed,
        enrollment_failure_passthrough_rejected,
        limitations: vec![
            "Pure deterministic contract harness; no live delegated Linux cgroup v2 subtree, real OOM killer, or physical PSI counters were executed.".into(),
            "AgentCgroup 65442d21's bash_wrapper.sh passthrough and exit-137=OOM assumptions are explicitly rejected rather than imported.".into(),
            "Optional memcg_bpf_ops / sched_ext eBPF arm remains gated Unsupported while stock cgroup v2 protocol remains independently completable.".into(),
            "Trace replay remains separate from a live agent adapting after feedback; repeated matched live host runs are required for physical latency/overhead claims.".into(),
        ],
    })
}
