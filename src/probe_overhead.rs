//! Issue #19: Measure bpftime probe completeness and observer overhead on bounded
//! native workloads alongside untraced control, application oracle (measuring own
//! perturbation), pinned static USDT (`a672a47c`) + async `tokio-dtrace` (`91f72de4`)
//! baseline, and kernel uprobes, keeping preload vs runtime-injection modes distinct.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::lifecycle_accounting::{
    partition_exclusive_lifecycle, ExclusiveCategory, ExclusivePartitionReport, MeasuredEntityKind,
    RawLifecycleInterval,
};
use crate::sha256::sha256_hex;

pub const PROBE_OVERHEAD_SCHEMA_V1: &str = "systems-lab.probe-overhead.v1";
pub const USDT_REF_REV: &str = "a672a47cdbdd4559de38a534105223230b416611";
pub const TOKIO_DTRACE_REF_REV: &str = "91f72de4510298aec4a3772d4eaef6426ec2f85e";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeArmKind {
    UntracedControl,
    ApplicationOracleBaseline,
    StaticUsdtTokioDtraceBaseline,
    KernelUprobe,
    BpftimeUserspaceUprobePreload,
    BpftimeUserspaceUprobeRuntimeInjection,
}

impl ProbeArmKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UntracedControl => "untraced_control",
            Self::ApplicationOracleBaseline => "application_oracle_baseline",
            Self::StaticUsdtTokioDtraceBaseline => "static_usdt_tokio_dtrace_baseline",
            Self::KernelUprobe => "kernel_uprobe",
            Self::BpftimeUserspaceUprobePreload => "bpftime_userspace_uprobe_preload",
            Self::BpftimeUserspaceUprobeRuntimeInjection => {
                "bpftime_userspace_uprobe_runtime_injection"
            }
        }
    }
}

/// Attach/preload and runtime-injection modes are NEVER conflated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachMode {
    NoneUntraced,
    InProcessOracle,
    StaticCompiledUsdtRegistration,
    KernelPerfUprobeAttach,
    UserspaceLdPreload,
    UserspaceRuntimeInjection,
}

impl AttachMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoneUntraced => "none_untraced",
            Self::InProcessOracle => "in_process_oracle",
            Self::StaticCompiledUsdtRegistration => "static_compiled_usdt_registration",
            Self::KernelPerfUprobeAttach => "kernel_perf_uprobe_attach",
            Self::UserspaceLdPreload => "userspace_ld_preload",
            Self::UserspaceRuntimeInjection => "userspace_runtime_injection",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeObservationStatus {
    CompleteReconciled,
    IncompleteBufferOverflow,
    IncompleteAttachGap,
    IncompleteEventLoss,
    UnsupportedPlatformOrSymbol,
    FailedAttachDeniedNoEscalation,
    IncompleteUnknownCleanup,
}

impl ProbeObservationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompleteReconciled => "complete_reconciled",
            Self::IncompleteBufferOverflow => "incomplete_buffer_overflow",
            Self::IncompleteAttachGap => "incomplete_attach_gap",
            Self::IncompleteEventLoss => "incomplete_event_loss",
            Self::UnsupportedPlatformOrSymbol => "unsupported_platform_or_symbol",
            Self::FailedAttachDeniedNoEscalation => "failed_attach_denied_no_escalation",
            Self::IncompleteUnknownCleanup => "incomplete_unknown_cleanup",
        }
    }
}

/// Pinned binary, build-id, symbol offset, compiler flags, and architecture identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetBinaryPin {
    pub binary_sha256: String,
    pub build_id: String,
    pub architecture: String,
    pub compiler_flags: String,
    pub symbol_name: String,
    pub symbol_offset_hex: String,
    pub provider_identity: String,
}

impl TargetBinaryPin {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("binary_sha256", JsonValue::str(&self.binary_sha256)),
            ("build_id", JsonValue::str(&self.build_id)),
            ("architecture", JsonValue::str(&self.architecture)),
            ("compiler_flags", JsonValue::str(&self.compiler_flags)),
            ("symbol_name", JsonValue::str(&self.symbol_name)),
            ("symbol_offset_hex", JsonValue::str(&self.symbol_offset_hex)),
            ("provider_identity", JsonValue::str(&self.provider_identity)),
        ])
    }
}

/// Async `tokio-dtrace` event kinds from the Issue #19 comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokioDtraceEventKind {
    TaskSpawn,
    TaskPollStart,
    TaskPollEnd,
    TaskTerminate,
    WorkerStart,
    WorkerPark,
    WorkerUnpark,
    WorkerStop,
}

impl TokioDtraceEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TaskSpawn => "task_spawn",
            Self::TaskPollStart => "task_poll_start",
            Self::TaskPollEnd => "task_poll_end",
            Self::TaskTerminate => "task_terminate",
            Self::WorkerStart => "worker_start",
            Self::WorkerPark => "worker_park",
            Self::WorkerUnpark => "worker_unpark",
            Self::WorkerStop => "worker_stop",
        }
    }
}

/// Scopes task IDs by `(run_id, process_id, task_id)` and keeps `task_id` strictly
/// separate from `worker_thread_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokioDtraceEvent {
    pub seq: u64,
    pub tick: u64,
    pub run_id: String,
    pub process_id: u32,
    pub task_id: Option<u64>,
    pub worker_thread_id: u64,
    pub kind: TokioDtraceEventKind,
}

impl TokioDtraceEvent {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("seq", JsonValue::UInt(self.seq)),
            ("tick", JsonValue::UInt(self.tick)),
            ("run_id", JsonValue::str(&self.run_id)),
            ("process_id", JsonValue::UInt(u64::from(self.process_id))),
            ("task_id", JsonValue::opt_u64(self.task_id)),
            ("worker_thread_id", JsonValue::UInt(self.worker_thread_id)),
            ("kind", JsonValue::str(self.kind.as_str())),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokioDtraceReconciliation {
    pub total_events: usize,
    pub distinct_scoped_tasks: usize,
    pub distinct_worker_threads: usize,
    pub terminate_before_poll_end_pairs_reconciled: usize,
    pub terminate_without_poll_end_accepted: usize,
    pub false_unmatched_polls: usize,
    pub incomplete_poll_intervals: usize,
    pub complete_causal_wakeup_trace_claimed: bool,
    pub reconciled_ok: bool,
}

impl TokioDtraceReconciliation {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("total_events", JsonValue::UInt(self.total_events as u64)),
            (
                "distinct_scoped_tasks",
                JsonValue::UInt(self.distinct_scoped_tasks as u64),
            ),
            (
                "distinct_worker_threads",
                JsonValue::UInt(self.distinct_worker_threads as u64),
            ),
            (
                "terminate_before_poll_end_pairs_reconciled",
                JsonValue::UInt(self.terminate_before_poll_end_pairs_reconciled as u64),
            ),
            (
                "terminate_without_poll_end_accepted",
                JsonValue::UInt(self.terminate_without_poll_end_accepted as u64),
            ),
            (
                "false_unmatched_polls",
                JsonValue::UInt(self.false_unmatched_polls as u64),
            ),
            (
                "incomplete_poll_intervals",
                JsonValue::UInt(self.incomplete_poll_intervals as u64),
            ),
            (
                "complete_causal_wakeup_trace_claimed",
                JsonValue::Bool(self.complete_causal_wakeup_trace_claimed),
            ),
            ("reconciled_ok", JsonValue::Bool(self.reconciled_ok)),
        ])
    }
}

/// Reconciles `tokio-dtrace` task & worker probe stream:
/// - Explicitly handles `TaskTerminate` occurring BEFORE `TaskPollEnd` when a poll
///   returns `Poll::Ready` without reporting a false unmatched poll.
/// - Does NOT assume every `TaskTerminate` has a following `TaskPollEnd`.
/// - Counts a second `TaskPollStart` on an already-active task as an incomplete prior
///   poll interval instead of silently overwriting it.
/// - Requires BOTH `false_unmatched_polls == 0` AND `incomplete_poll_intervals == 0`
///   for `reconciled_ok`.
pub fn reconcile_tokio_dtrace_stream(events: &[TokioDtraceEvent]) -> TokioDtraceReconciliation {
    type ScopedTask = (String, u32, u64);
    let mut scoped_tasks: BTreeSet<ScopedTask> = BTreeSet::new();
    let mut workers: BTreeSet<u64> = BTreeSet::new();
    let mut in_poll: BTreeMap<ScopedTask, bool> = BTreeMap::new();
    let mut terminated_during_poll: BTreeSet<ScopedTask> = BTreeSet::new();
    let mut terminate_before_poll_end_pairs = 0usize;
    let mut terminate_without_poll_end = 0usize;
    let mut false_unmatched_polls = 0usize;
    let mut overwritten_incomplete_polls = 0usize;

    for ev in events {
        workers.insert(ev.worker_thread_id);
        let Some(tid) = ev.task_id else {
            continue;
        };
        let key = (ev.run_id.clone(), ev.process_id, tid);
        scoped_tasks.insert(key.clone());

        match ev.kind {
            TokioDtraceEventKind::TaskSpawn => {
                in_poll.entry(key).or_insert(false);
            }
            TokioDtraceEventKind::TaskPollStart => {
                if in_poll.get(&key).copied().unwrap_or(false) {
                    // Prior poll-start was never closed -> record as incomplete interval!
                    overwritten_incomplete_polls += 1;
                }
                in_poll.insert(key, true);
            }
            TokioDtraceEventKind::TaskTerminate => {
                if in_poll.get(&key).copied().unwrap_or(false) {
                    terminated_during_poll.insert(key);
                } else {
                    terminate_without_poll_end += 1;
                }
            }
            TokioDtraceEventKind::TaskPollEnd => {
                if terminated_during_poll.remove(&key) {
                    terminate_before_poll_end_pairs += 1;
                    in_poll.insert(key, false);
                } else if in_poll.get(&key).copied().unwrap_or(false) {
                    in_poll.insert(key, false);
                } else {
                    false_unmatched_polls += 1;
                }
            }
            TokioDtraceEventKind::WorkerStart
            | TokioDtraceEventKind::WorkerPark
            | TokioDtraceEventKind::WorkerUnpark
            | TokioDtraceEventKind::WorkerStop => {}
        }
    }

    let trailing_open_polls = in_poll.values().filter(|&&active| active).count();
    let incomplete_poll_intervals = overwritten_incomplete_polls + trailing_open_polls;

    TokioDtraceReconciliation {
        total_events: events.len(),
        distinct_scoped_tasks: scoped_tasks.len(),
        distinct_worker_threads: workers.len(),
        terminate_before_poll_end_pairs_reconciled: terminate_before_poll_end_pairs,
        terminate_without_poll_end_accepted: terminate_without_poll_end,
        false_unmatched_polls,
        incomplete_poll_intervals,
        complete_causal_wakeup_trace_claimed: false,
        reconciled_ok: false_unmatched_polls == 0 && incomplete_poll_intervals == 0,
    }
}

/// Probe-disabled negative control for USDT: executes untraced, probe-disabled, and
/// probe-enabled paths independently, compares their independently computed digests,
/// and verifies disabled closures == 0 while enabled closures == calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsdtDisabledControlResult {
    pub calls_executed: u64,
    pub disabled_closures_evaluated: u64,
    pub enabled_closures_evaluated: u64,
    pub fixture_output_digest_untraced: String,
    pub fixture_output_digest_probe_disabled: String,
    pub fixture_output_digest_probe_enabled: String,
    pub side_effect_free_verified: bool,
}

impl UsdtDisabledControlResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("calls_executed", JsonValue::UInt(self.calls_executed)),
            (
                "disabled_closures_evaluated",
                JsonValue::UInt(self.disabled_closures_evaluated),
            ),
            (
                "enabled_closures_evaluated",
                JsonValue::UInt(self.enabled_closures_evaluated),
            ),
            (
                "fixture_output_digest_untraced",
                JsonValue::str(&self.fixture_output_digest_untraced),
            ),
            (
                "fixture_output_digest_probe_disabled",
                JsonValue::str(&self.fixture_output_digest_probe_disabled),
            ),
            (
                "fixture_output_digest_probe_enabled",
                JsonValue::str(&self.fixture_output_digest_probe_enabled),
            ),
            (
                "side_effect_free_verified",
                JsonValue::Bool(self.side_effect_free_verified),
            ),
        ])
    }
}

fn execute_fixture_path(calls: u64, probe_registered: bool, probe_enabled: bool) -> (String, u64) {
    let mut closure_evals = 0u64;
    let mut workload_sum = 0u64;
    let mut observed_log_count = 0u64;
    for i in 1..=calls {
        workload_sum += i * 7;
        if probe_registered && probe_enabled {
            // Side-effect-free argument closure evaluated ONLY when probe is enabled
            closure_evals += 1;
            let _arg = (i, workload_sum);
            observed_log_count += 1;
        }
    }
    let _ = observed_log_count;
    let digest = sha256_hex(format!("fixture-sum:{workload_sum}").as_bytes());
    (digest, closure_evals)
}

pub fn run_usdt_disabled_negative_control(calls: u64) -> UsdtDisabledControlResult {
    let (digest_untraced, _) = execute_fixture_path(calls, false, false);
    let (digest_disabled, disabled_closures) = execute_fixture_path(calls, true, false);
    let (digest_enabled, enabled_closures) = execute_fixture_path(calls, true, true);
    let side_effect_free_verified = disabled_closures == 0
        && enabled_closures == calls
        && digest_untraced == digest_disabled
        && digest_untraced == digest_enabled;

    UsdtDisabledControlResult {
        calls_executed: calls,
        disabled_closures_evaluated: disabled_closures,
        enabled_closures_evaluated: enabled_closures,
        fixture_output_digest_untraced: digest_untraced,
        fixture_output_digest_probe_disabled: digest_disabled,
        fixture_output_digest_probe_enabled: digest_enabled,
        side_effect_free_verified,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeArmEvaluation {
    pub arm: ProbeArmKind,
    pub attach_mode: AttachMode,
    pub target_arch: String,
    pub expected_calls: u64,
    pub observed_calls: u64,
    pub duplicate_events: u64,
    pub missing_events: u64,
    pub buffer_overflow_events: u64,
    pub attach_gap_events: u64,
    pub per_thread_attribution_ok: Option<bool>,
    pub nested_calls_preserved: Option<bool>,
    pub compile_startup_ticks: u64,
    pub attach_ticks: u64,
    pub steady_state_ticks: u64,
    pub detach_recovery_ticks: u64,
    pub oracle_perturbation_ticks: u64,
    pub physical_latency_ns: EvidenceValue<u64>,
    pub observer_cpu_us: EvidenceValue<u64>,
    pub observer_memory_bytes: EvidenceValue<u64>,
    pub status: ProbeObservationStatus,
    pub lifecycle_trace: ExclusivePartitionReport,
}

impl ProbeArmEvaluation {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            ("attach_mode", JsonValue::str(self.attach_mode.as_str())),
            ("target_arch", JsonValue::str(&self.target_arch)),
            ("expected_calls", JsonValue::UInt(self.expected_calls)),
            ("observed_calls", JsonValue::UInt(self.observed_calls)),
            ("duplicate_events", JsonValue::UInt(self.duplicate_events)),
            ("missing_events", JsonValue::UInt(self.missing_events)),
            (
                "buffer_overflow_events",
                JsonValue::UInt(self.buffer_overflow_events),
            ),
            ("attach_gap_events", JsonValue::UInt(self.attach_gap_events)),
            (
                "per_thread_attribution_ok",
                self.per_thread_attribution_ok
                    .map_or(JsonValue::Null, JsonValue::Bool),
            ),
            (
                "nested_calls_preserved",
                self.nested_calls_preserved
                    .map_or(JsonValue::Null, JsonValue::Bool),
            ),
            (
                "compile_startup_ticks",
                JsonValue::UInt(self.compile_startup_ticks),
            ),
            ("attach_ticks", JsonValue::UInt(self.attach_ticks)),
            (
                "steady_state_ticks",
                JsonValue::UInt(self.steady_state_ticks),
            ),
            (
                "detach_recovery_ticks",
                JsonValue::UInt(self.detach_recovery_ticks),
            ),
            (
                "oracle_perturbation_ticks",
                JsonValue::UInt(self.oracle_perturbation_ticks),
            ),
            ("physical_latency_ns", self.physical_latency_ns.to_json()),
            ("observer_cpu_us", self.observer_cpu_us.to_json()),
            (
                "observer_memory_bytes",
                self.observer_memory_bytes.to_json(),
            ),
            ("status", JsonValue::str(self.status.as_str())),
            (
                "lifecycle_conservation_verified",
                JsonValue::Bool(self.lifecycle_trace.conservation_verified),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureAndEdgeCaseRecord {
    pub case_id: String,
    pub status: ProbeObservationStatus,
    pub silent_privilege_escalation_occurred: bool,
    pub fixture_resumed_and_reclaimed: bool,
    pub complete_observation_claim_permitted: bool,
    pub detail: String,
}

impl FailureAndEdgeCaseRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("status", JsonValue::str(self.status.as_str())),
            (
                "silent_privilege_escalation_occurred",
                JsonValue::Bool(self.silent_privilege_escalation_occurred),
            ),
            (
                "fixture_resumed_and_reclaimed",
                JsonValue::Bool(self.fixture_resumed_and_reclaimed),
            ),
            (
                "complete_observation_claim_permitted",
                JsonValue::Bool(self.complete_observation_claim_permitted),
            ),
            ("detail", JsonValue::str(&self.detail)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeOverheadReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_native_probe_runtime: EvidenceClass,
    pub pinned_binary: TargetBinaryPin,
    pub usdt_revision: String,
    pub usdt_license: String,
    pub tokio_dtrace_revision: String,
    pub arm_evaluations: Vec<ProbeArmEvaluation>,
    pub usdt_disabled_control: UsdtDisabledControlResult,
    pub tokio_dtrace_reconciliation: TokioDtraceReconciliation,
    pub arm64_target_cell_qualified: bool,
    pub syscall_profile_separate_cohort_status: String,
    pub failure_and_unsupported_cases: Vec<FailureAndEdgeCaseRecord>,
    pub diagnostic_only_trust_boundary_note: String,
    pub physical_speedup_outcome: ComparativeOutcome,
    pub limitations: Vec<String>,
}

impl ProbeOverheadReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_native_probe_runtime",
                JsonValue::str(self.external_native_probe_runtime.as_str()),
            ),
            ("pinned_binary", self.pinned_binary.to_json()),
            ("usdt_revision", JsonValue::str(&self.usdt_revision)),
            ("usdt_license", JsonValue::str(&self.usdt_license)),
            (
                "tokio_dtrace_revision",
                JsonValue::str(&self.tokio_dtrace_revision),
            ),
            (
                "arm_evaluations",
                JsonValue::Array(self.arm_evaluations.iter().map(|a| a.to_json()).collect()),
            ),
            (
                "usdt_disabled_control",
                self.usdt_disabled_control.to_json(),
            ),
            (
                "tokio_dtrace_reconciliation",
                self.tokio_dtrace_reconciliation.to_json(),
            ),
            (
                "arm64_target_cell_qualified",
                JsonValue::Bool(self.arm64_target_cell_qualified),
            ),
            (
                "syscall_profile_separate_cohort_status",
                JsonValue::str(&self.syscall_profile_separate_cohort_status),
            ),
            (
                "failure_and_unsupported_cases",
                JsonValue::Array(
                    self.failure_and_unsupported_cases
                        .iter()
                        .map(|f| f.to_json())
                        .collect(),
                ),
            ),
            (
                "diagnostic_only_trust_boundary_note",
                JsonValue::str(&self.diagnostic_only_trust_boundary_note),
            ),
            (
                "physical_speedup_outcome",
                JsonValue::str(self.physical_speedup_outcome.as_str()),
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
            "# Issue #19: Probe Completeness & Observer Overhead (`bpftime`, Kernel Uprobes, Static USDT / `tokio-dtrace`)\n"
        )
        .expect("String write");
        writeln!(
            out,
            "- **Evidence class**: `{}` (external native probe runtime: `{}`)",
            self.evidence_class.as_str(),
            self.external_native_probe_runtime.as_str()
        )
        .expect("String write");
        writeln!(
            out,
            "- **Pinned static probes**: `usdt@{}` (`{}`), `tokio-dtrace@{}` (`arm64` cell qualified: `{}`)",
            self.usdt_revision,
            self.usdt_license,
            self.tokio_dtrace_revision,
            self.arm64_target_cell_qualified
        )
        .expect("String write");
        writeln!(
            out,
            "- **Tokio-dtrace `terminate`-before-`poll-end` reconciled**: `{}` (`false_unmatched_polls = {}`, `incomplete_poll_intervals = {}`)\n",
            self.tokio_dtrace_reconciliation
                .terminate_before_poll_end_pairs_reconciled,
            self.tokio_dtrace_reconciliation.false_unmatched_polls,
            self.tokio_dtrace_reconciliation.incomplete_poll_intervals
        )
        .expect("String write");
        out.push_str(
            "| Arm | Attach Mode | Observed/Expected | Startup/Attach/Steady/Detach | Status |\n\
             | --- | --- | --- | --- | --- |\n",
        );
        for arm in &self.arm_evaluations {
            writeln!(
                out,
                "| `{}` | `{}` | {}/{} | {}/{}/{}/{} | `{}` |",
                arm.arm.as_str(),
                arm.attach_mode.as_str(),
                arm.observed_calls,
                arm.expected_calls,
                arm.compile_startup_ticks,
                arm.attach_ticks,
                arm.steady_state_ticks,
                arm.detach_recovery_ticks,
                arm.status.as_str()
            )
            .expect("String write");
        }
        out
    }
}

fn make_probe_trace(
    arm: ProbeArmKind,
    prep: u64,
    exec: u64,
    cleanup: u64,
) -> Result<ExclusivePartitionReport, String> {
    let total = prep + exec + cleanup;
    partition_exclusive_lifecycle(
        &format!("probe-{}", arm.as_str()),
        EvidenceClass::BoundedContractHarness,
        MeasuredEntityKind::Worker,
        arm.as_str(),
        "logical_ticks",
        0,
        total,
        &[
            RawLifecycleInterval {
                observation_id: "p-prep".into(),
                source_owner: "systems-lab-probe-harness".into(),
                entity_id: arm.as_str().into(),
                deployment_generation: "dep-b3-19".into(),
                category: ExclusiveCategory::Preparation,
                start_tick: Some(0),
                end_tick: Some(prep),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "compile_startup_attach".into(),
                outcome_label: "bounded".into(),
            },
            RawLifecycleInterval {
                observation_id: "p-steady".into(),
                source_owner: "systems-lab-probe-harness".into(),
                entity_id: arm.as_str().into(),
                deployment_generation: "dep-b3-19".into(),
                category: ExclusiveCategory::Execution,
                start_tick: Some(prep),
                end_tick: Some(prep + exec),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "steady_state_probe_collection".into(),
                outcome_label: "bounded".into(),
            },
            RawLifecycleInterval {
                observation_id: "p-detach".into(),
                source_owner: "systems-lab-probe-harness".into(),
                entity_id: arm.as_str().into(),
                deployment_generation: "dep-b3-19".into(),
                category: ExclusiveCategory::Cleanup,
                start_tick: Some(prep + exec),
                end_tick: Some(total),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "detach_and_reclaim".into(),
                outcome_label: "bounded".into(),
            },
        ],
    )
}

pub fn run_probe_overhead_suite() -> Result<ProbeOverheadReport, String> {
    let pinned_binary = TargetBinaryPin {
        binary_sha256: sha256_hex(b"systems-lab-native-probe-fixture-x86_64-v1"),
        build_id: "gnu-build-id-fixture-19-x86_64".into(),
        architecture: "x86_64-unknown-linux-gnu".into(),
        compiler_flags: "-C opt-level=2 -C debuginfo=2 -C force-frame-pointers=yes".into(),
        symbol_name: "fixture_work_step_noinline".into(),
        symbol_offset_hex: "0x00001420".into(),
        provider_identity: "systems_lab_fixture_usdt_v1".into(),
    };

    let expected_calls = 64u64;
    // 6 distinct arms keeping UntracedControl, ApplicationOracle, StaticUSDT/tokio-dtrace,
    // KernelUprobe, Bpftime LD_PRELOAD, and Bpftime RuntimeInjection strictly separate!
    let arm_specs = [
        (
            ProbeArmKind::UntracedControl,
            AttachMode::NoneUntraced,
            0u64,
            0u64,
            2,
            0,
            20,
            1,
            0,
            ProbeObservationStatus::CompleteReconciled,
        ),
        (
            ProbeArmKind::ApplicationOracleBaseline,
            AttachMode::InProcessOracle,
            expected_calls,
            0,
            2,
            1,
            23,
            1,
            3,
            ProbeObservationStatus::CompleteReconciled,
        ),
        (
            ProbeArmKind::StaticUsdtTokioDtraceBaseline,
            AttachMode::StaticCompiledUsdtRegistration,
            expected_calls,
            0,
            3,
            2,
            22,
            2,
            0,
            ProbeObservationStatus::CompleteReconciled,
        ),
        (
            ProbeArmKind::KernelUprobe,
            AttachMode::KernelPerfUprobeAttach,
            expected_calls,
            0,
            2,
            5,
            31,
            3,
            0,
            ProbeObservationStatus::CompleteReconciled,
        ),
        (
            ProbeArmKind::BpftimeUserspaceUprobePreload,
            AttachMode::UserspaceLdPreload,
            expected_calls,
            0,
            4,
            3,
            24,
            2,
            0,
            ProbeObservationStatus::CompleteReconciled,
        ),
        (
            // Runtime injection attaches mid-startup -> incurs distinct attach gap + recovery cost!
            ProbeArmKind::BpftimeUserspaceUprobeRuntimeInjection,
            AttachMode::UserspaceRuntimeInjection,
            expected_calls - 2,
            2,
            4,
            7,
            25,
            4,
            0,
            ProbeObservationStatus::IncompleteAttachGap,
        ),
    ];

    let mut arm_evaluations = Vec::new();
    for (arm, mode, observed, attach_gap, startup, attach, steady, detach, oracle_pert, status) in
        arm_specs
    {
        let is_untraced = arm == ProbeArmKind::UntracedControl;
        let missing = if is_untraced {
            0
        } else {
            expected_calls.saturating_sub(observed)
        };
        arm_evaluations.push(ProbeArmEvaluation {
            arm,
            attach_mode: mode,
            target_arch: "x86_64-unknown-linux-gnu".into(),
            expected_calls,
            observed_calls: observed,
            duplicate_events: 0,
            missing_events: missing,
            buffer_overflow_events: 0,
            attach_gap_events: attach_gap,
            per_thread_attribution_ok: if is_untraced { None } else { Some(true) },
            nested_calls_preserved: if is_untraced { None } else { Some(true) },
            compile_startup_ticks: startup,
            attach_ticks: attach,
            steady_state_ticks: steady,
            detach_recovery_ticks: detach,
            oracle_perturbation_ticks: oracle_pert,
            physical_latency_ns: EvidenceValue::Unsupported {
                reason: "logical ticks do not establish physical nanosecond uprobe/bpftime cost"
                    .into(),
            },
            observer_cpu_us: EvidenceValue::Unknown {
                reason: "contract harness; no live observer CPU sample".into(),
            },
            observer_memory_bytes: EvidenceValue::Unknown {
                reason: "contract harness; no live observer RSS sample".into(),
            },
            status,
            lifecycle_trace: make_probe_trace(arm, startup + attach, steady, detach)?,
        });
    }

    let usdt_disabled_control = run_usdt_disabled_negative_control(expected_calls);

    let tokio_events = vec![
        TokioDtraceEvent {
            seq: 1,
            tick: 1,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: None,
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::WorkerStart,
        },
        TokioDtraceEvent {
            seq: 2,
            tick: 2,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(101),
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::TaskSpawn,
        },
        TokioDtraceEvent {
            seq: 3,
            tick: 3,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(101),
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::TaskPollStart,
        },
        TokioDtraceEvent {
            seq: 4,
            tick: 5,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(101),
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::TaskPollEnd,
        },
        TokioDtraceEvent {
            seq: 5,
            tick: 6,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(102),
            worker_thread_id: 2,
            kind: TokioDtraceEventKind::TaskSpawn,
        },
        TokioDtraceEvent {
            seq: 6,
            tick: 7,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(101),
            worker_thread_id: 2,
            kind: TokioDtraceEventKind::TaskPollStart,
        },
        TokioDtraceEvent {
            seq: 7,
            tick: 9,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(101),
            worker_thread_id: 2,
            kind: TokioDtraceEventKind::TaskTerminate,
        },
        TokioDtraceEvent {
            seq: 8,
            tick: 9,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(101),
            worker_thread_id: 2,
            kind: TokioDtraceEventKind::TaskPollEnd,
        },
        TokioDtraceEvent {
            seq: 9,
            tick: 10,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: Some(102),
            worker_thread_id: 2,
            kind: TokioDtraceEventKind::TaskTerminate,
        },
        TokioDtraceEvent {
            seq: 10,
            tick: 11,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: None,
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::WorkerPark,
        },
        TokioDtraceEvent {
            seq: 11,
            tick: 12,
            run_id: "run-19-a".into(),
            process_id: 4100,
            task_id: None,
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::WorkerStop,
        },
    ];
    let tokio_dtrace_reconciliation = reconcile_tokio_dtrace_stream(&tokio_events);

    let failure_and_unsupported_cases = vec![
        FailureAndEdgeCaseRecord {
            case_id: "inlined_or_stripped_symbol".into(),
            status: ProbeObservationStatus::UnsupportedPlatformOrSymbol,
            silent_privilege_escalation_occurred: false,
            fixture_resumed_and_reclaimed: true,
            complete_observation_claim_permitted: false,
            detail: "Inlined/stripped target symbol produces explicit Unsupported result rather than zero-event success.".into(),
        },
        FailureAndEdgeCaseRecord {
            case_id: "denied_attach_no_silent_escalation".into(),
            status: ProbeObservationStatus::FailedAttachDeniedNoEscalation,
            silent_privilege_escalation_occurred: false,
            fixture_resumed_and_reclaimed: true,
            complete_observation_claim_permitted: false,
            detail: "Denied ptrace/uprobe attach never escalates privileges or widens target scope; fixture resumes cleanly.".into(),
        },
        FailureAndEdgeCaseRecord {
            case_id: "buffer_overflow_and_attach_gap".into(),
            status: ProbeObservationStatus::IncompleteBufferOverflow,
            silent_privilege_escalation_occurred: false,
            fixture_resumed_and_reclaimed: true,
            complete_observation_claim_permitted: false,
            detail: "Ring-buffer overflow and attach gaps remain distinct incomplete outcomes.".into(),
        },
        FailureAndEdgeCaseRecord {
            case_id: "observer_failure_unknown_cleanup".into(),
            status: ProbeObservationStatus::IncompleteUnknownCleanup,
            silent_privilege_escalation_occurred: false,
            fixture_resumed_and_reclaimed: false,
            complete_observation_claim_permitted: false,
            detail: "Unknown cleanup after observer crash blocks any claim of complete observation.".into(),
        },
        FailureAndEdgeCaseRecord {
            case_id: "aarch64_usdt_unqualified_cell".into(),
            status: ProbeObservationStatus::UnsupportedPlatformOrSymbol,
            silent_privilege_escalation_occurred: false,
            fixture_resumed_and_reclaimed: true,
            complete_observation_claim_permitted: false,
            detail: "USDT README Linux example is x86-64; ARM/AArch64 requires its own executed target/toolchain cell.".into(),
        },
    ];

    Ok(ProbeOverheadReport {
        schema: PROBE_OVERHEAD_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_native_probe_runtime: EvidenceClass::UnavailableExternalRuntime,
        pinned_binary,
        usdt_revision: USDT_REF_REV.into(),
        usdt_license: "Apache-2.0".into(),
        tokio_dtrace_revision: TOKIO_DTRACE_REF_REV.into(),
        arm_evaluations,
        usdt_disabled_control,
        tokio_dtrace_reconciliation,
        arm64_target_cell_qualified: false,
        syscall_profile_separate_cohort_status:
            "separate_unexecuted_cohort_distinct_permissions_and_semantics".into(),
        failure_and_unsupported_cases,
        diagnostic_only_trust_boundary_note:
            "Diagnostic observation only: a userspace observer inside the target trust boundary is NOT independent enforcement against a malicious target, and timing perturbation does NOT establish deterministic replay."
                .into(),
        physical_speedup_outcome: ComparativeOutcome::Unsupported,
        limitations: vec![
            "Pure deterministic contract harness; no live native x86_64/AArch64 target binary, kernel uprobe, bpftime runtime, or USDT/tokio-dtrace collector was executed.".into(),
            "bpftime 2023 blog uprobe/syscall nanosecond numbers (232.57691 ns vs 151.82801 ns) are external hypotheses, not project measurements.".into(),
            "No return-value replacement, arbitrary hotpatching, or live production injection is included.".into(),
            "slog-dtrace (f373696b) and statemap (ed5899cd) are logging/rendering references only; no new collector or UI is introduced.".into(),
        ],
    })
}
