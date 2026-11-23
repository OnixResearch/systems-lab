//! Issue #11: Reproducible Molten–Golem benchmark with matched durability
//! semantics (single-host process-restart scope).
//!
//! Enforces pinned manifest fields, semantic contract qualification (keyed
//! updates, duplicate op-ID idempotency, mid-acknowledgement & uncertain-outcome
//! interruption, process restart, readback agreement) BEFORE any timing
//! comparison, explicit negative controls (in-memory volatile baseline and
//! queue-acceptance-ack substitution), cohort/artifact rejection, and Aspen's
//! structural cross-runtime ranking guard.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{EvidenceClass, EvidenceValue, PreparationMode};
use crate::json::JsonValue;
use crate::sha256::sha256_hex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersistenceFlushMode {
    FsyncDurable,
    WriteAheadLogDurable,
    InMemoryVolatile,
    Unknown,
}

impl PersistenceFlushMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FsyncDurable => "fsync_durable",
            Self::WriteAheadLogDurable => "write_ahead_log_durable",
            Self::InMemoryVolatile => "in_memory_volatile",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_durable(self) -> bool {
        matches!(self, Self::FsyncDurable | Self::WriteAheadLogDurable)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckBoundary {
    PostDurableCommit,
    QueueAcceptanceOnly,
    Unknown,
}

impl AckBoundary {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PostDurableCommit => "post_durable_commit",
            Self::QueueAcceptanceOnly => "queue_acceptance_only",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableAdapterPin {
    pub adapter_id: String,
    pub system_name: String,
    pub source_revision: String,
    pub adapter_config: String,
    pub retry_idempotency_policy: String,
    pub measurement_limits: String,
    pub fault_schedule_id: String,
    pub artifact_digest_expected: String,
    pub artifact_digest_observed: String,
    pub persistence_mode: PersistenceFlushMode,
    pub ack_boundary: AckBoundary,
    pub storage_cohort_id: String,
    pub workload_id: String,
    pub preparation: PreparationMode,
    pub hidden_warm_state_detected: bool,
    pub concurrency: usize,
    pub repetitions: u32,
}

impl DurableAdapterPin {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("adapter_id", JsonValue::str(&self.adapter_id)),
            ("system_name", JsonValue::str(&self.system_name)),
            ("source_revision", JsonValue::str(&self.source_revision)),
            ("adapter_config", JsonValue::str(&self.adapter_config)),
            (
                "retry_idempotency_policy",
                JsonValue::str(&self.retry_idempotency_policy),
            ),
            (
                "measurement_limits",
                JsonValue::str(&self.measurement_limits),
            ),
            ("fault_schedule_id", JsonValue::str(&self.fault_schedule_id)),
            (
                "artifact_digest_expected",
                JsonValue::str(&self.artifact_digest_expected),
            ),
            (
                "artifact_digest_observed",
                JsonValue::str(&self.artifact_digest_observed),
            ),
            (
                "persistence_mode",
                JsonValue::str(self.persistence_mode.as_str()),
            ),
            ("ack_boundary", JsonValue::str(self.ack_boundary.as_str())),
            ("storage_cohort_id", JsonValue::str(&self.storage_cohort_id)),
            ("workload_id", JsonValue::str(&self.workload_id)),
            ("preparation", JsonValue::str(self.preparation.as_str())),
            (
                "hidden_warm_state_detected",
                JsonValue::Bool(self.hidden_warm_state_detected),
            ),
            ("concurrency", JsonValue::UInt(self.concurrency as u64)),
            ("repetitions", JsonValue::UInt(u64::from(self.repetitions))),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurableFaultInjection {
    None,
    RestartAfterDurableCommitBeforeAck,
    RestartAfterReceiptBeforeCommit,
    RestartMidBatch,
}

impl DurableFaultInjection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RestartAfterDurableCommitBeforeAck => "restart_after_durable_commit_before_ack",
            Self::RestartAfterReceiptBeforeCommit => "restart_after_receipt_before_commit",
            Self::RestartMidBatch => "restart_mid_batch",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyedStateOp {
    pub op_id: String,
    pub key: String,
    pub delta: i64,
    pub is_duplicate_retry: bool,
    pub fault: DurableFaultInjection,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultObservationEvent {
    pub seq: u64,
    pub op_id: String,
    pub fault: DurableFaultInjection,
    pub outcome_note: String,
}

impl FaultObservationEvent {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("seq", JsonValue::UInt(self.seq)),
            ("op_id", JsonValue::str(&self.op_id)),
            ("fault", JsonValue::str(self.fault.as_str())),
            ("outcome_note", JsonValue::str(&self.outcome_note)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableAdapterEvaluation {
    pub pin: DurableAdapterPin,
    pub evidence_class: EvidenceClass,
    pub planned_op_invocations: usize,
    pub unique_planned_ops: usize,
    pub unique_acknowledged_ops: usize,
    pub duplicate_ops_idempotent_ok: bool,
    pub uncertain_outcome_reconciled_ok: bool,
    pub acknowledged_survived_restart: bool,
    pub final_readback_matches_authoritative: bool,
    pub semantic_contract_passed: bool,
    pub comparability_rejection_reasons: Vec<String>,
    pub raw_op_latency_ticks: Vec<u64>,
    pub recovery_ticks: Vec<u64>,
    pub client_latency_ms: EvidenceValue<u64>,
    pub completed_ops_per_sec: EvidenceValue<u64>,
    pub host_resource_bytes: EvidenceValue<u64>,
    pub fault_events: Vec<FaultObservationEvent>,
}

impl DurableAdapterEvaluation {
    pub fn comparable_for_timing(&self) -> bool {
        self.semantic_contract_passed && self.comparability_rejection_reasons.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("pin", self.pin.to_json()),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "planned_op_invocations",
                JsonValue::UInt(self.planned_op_invocations as u64),
            ),
            (
                "unique_planned_ops",
                JsonValue::UInt(self.unique_planned_ops as u64),
            ),
            (
                "unique_acknowledged_ops",
                JsonValue::UInt(self.unique_acknowledged_ops as u64),
            ),
            (
                "duplicate_ops_idempotent_ok",
                JsonValue::Bool(self.duplicate_ops_idempotent_ok),
            ),
            (
                "uncertain_outcome_reconciled_ok",
                JsonValue::Bool(self.uncertain_outcome_reconciled_ok),
            ),
            (
                "acknowledged_survived_restart",
                JsonValue::Bool(self.acknowledged_survived_restart),
            ),
            (
                "final_readback_matches_authoritative",
                JsonValue::Bool(self.final_readback_matches_authoritative),
            ),
            (
                "semantic_contract_passed",
                JsonValue::Bool(self.semantic_contract_passed),
            ),
            (
                "comparable_for_timing",
                JsonValue::Bool(self.comparable_for_timing()),
            ),
            (
                "comparability_rejection_reasons",
                JsonValue::Array(
                    self.comparability_rejection_reasons
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "raw_op_latency_ticks",
                JsonValue::Array(
                    self.raw_op_latency_ticks
                        .iter()
                        .map(|&v| JsonValue::UInt(v))
                        .collect(),
                ),
            ),
            (
                "recovery_ticks",
                JsonValue::Array(
                    self.recovery_ticks
                        .iter()
                        .map(|&v| JsonValue::UInt(v))
                        .collect(),
                ),
            ),
            ("client_latency_ms", self.client_latency_ms.to_json()),
            (
                "completed_ops_per_sec",
                self.completed_ops_per_sec.to_json(),
            ),
            ("host_resource_bytes", self.host_resource_bytes.to_json()),
            (
                "fault_events",
                JsonValue::Array(
                    self.fault_events
                        .iter()
                        .map(FaultObservationEvent::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

pub fn common_durable_workload() -> Vec<KeyedStateOp> {
    vec![
        KeyedStateOp {
            op_id: "op-01".into(),
            key: "acct-alpha".into(),
            delta: 100,
            is_duplicate_retry: false,
            fault: DurableFaultInjection::None,
        },
        // Duplicate of op-01 MUST NOT double-apply
        KeyedStateOp {
            op_id: "op-01".into(),
            key: "acct-alpha".into(),
            delta: 100,
            is_duplicate_retry: true,
            fault: DurableFaultInjection::None,
        },
        KeyedStateOp {
            op_id: "op-02".into(),
            key: "acct-beta".into(),
            delta: 50,
            is_duplicate_retry: false,
            fault: DurableFaultInjection::RestartMidBatch,
        },
        // Uncertain outcome: crash AFTER durable commit BEFORE client ack, followed by retry
        KeyedStateOp {
            op_id: "op-03".into(),
            key: "acct-alpha".into(),
            delta: 25,
            is_duplicate_retry: false,
            fault: DurableFaultInjection::RestartAfterDurableCommitBeforeAck,
        },
        KeyedStateOp {
            op_id: "op-03".into(),
            key: "acct-alpha".into(),
            delta: 25,
            is_duplicate_retry: true,
            fault: DurableFaultInjection::None,
        },
        // Crash AFTER client receipt BEFORE commit, followed by clean retry
        KeyedStateOp {
            op_id: "op-04".into(),
            key: "acct-beta".into(),
            delta: 15,
            is_duplicate_retry: false,
            fault: DurableFaultInjection::RestartAfterReceiptBeforeCommit,
        },
        KeyedStateOp {
            op_id: "op-04".into(),
            key: "acct-beta".into(),
            delta: 15,
            is_duplicate_retry: true,
            fault: DurableFaultInjection::None,
        },
    ]
}

/// Evaluate one adapter contract against the common keyed-state workload and
/// process-restart fault schedule.
pub fn evaluate_durable_adapter(
    pin: DurableAdapterPin,
    workload: &[KeyedStateOp],
    base_op_ticks: u64,
    base_recovery_ticks: u64,
) -> DurableAdapterEvaluation {
    let mut rejections = Vec::new();
    if pin.artifact_digest_expected != pin.artifact_digest_observed {
        rejections.push("substituted_artifact_digest_mismatch".into());
    }
    if !pin.persistence_mode.is_durable() {
        rejections.push(format!(
            "weaker_or_unknown_durability:{}",
            pin.persistence_mode.as_str()
        ));
    }
    if pin.ack_boundary != AckBoundary::PostDurableCommit {
        rejections.push(format!(
            "incompatible_ack_boundary:{}",
            pin.ack_boundary.as_str()
        ));
    }
    if pin.hidden_warm_state_detected {
        rejections.push("hidden_warm_state_detected".into());
    }
    if pin.repetitions == 0 {
        rejections.push("missing_samples_zero_repetitions".into());
    }

    // Authoritative expected state after all unique op_ids settle
    let mut expected_state: BTreeMap<String, i64> = BTreeMap::new();
    let mut expected_unique = BTreeSet::new();
    for op in workload {
        if expected_unique.insert(op.op_id.clone()) {
            *expected_state.entry(op.key.clone()).or_insert(0) += op.delta;
        }
    }

    let mut durable_store: BTreeMap<String, i64> = BTreeMap::new();
    let mut volatile_mem: BTreeMap<String, i64> = BTreeMap::new();
    let mut committed_op_ids: BTreeSet<String> = BTreeSet::new();
    let mut acked_op_ids: BTreeSet<String> = BTreeSet::new();
    let mut duplicate_idempotent_ok = true;
    let mut uncertain_reconciled_ok = true;
    let mut acknowledged_survived_restart = true;
    let mut fault_events = Vec::new();
    let mut raw_op_latency_ticks = Vec::new();
    let mut recovery_ticks = Vec::new();
    let mut seq = 0u64;

    for (idx, op) in workload.iter().enumerate() {
        let tick = base_op_ticks + (idx as u64 % 3);
        raw_op_latency_ticks.push(tick);

        match op.fault {
            DurableFaultInjection::None => {
                if !committed_op_ids.contains(&op.op_id) {
                    *volatile_mem.entry(op.key.clone()).or_insert(0) += op.delta;
                    if pin.persistence_mode.is_durable() {
                        *durable_store.entry(op.key.clone()).or_insert(0) += op.delta;
                        committed_op_ids.insert(op.op_id.clone());
                    }
                    acked_op_ids.insert(op.op_id.clone());
                } else {
                    // Duplicate retry: idempotent dedup
                    acked_op_ids.insert(op.op_id.clone());
                }
            }
            DurableFaultInjection::RestartMidBatch => {
                seq += 1;
                *volatile_mem.entry(op.key.clone()).or_insert(0) += op.delta;
                if pin.persistence_mode.is_durable() {
                    *durable_store.entry(op.key.clone()).or_insert(0) += op.delta;
                    committed_op_ids.insert(op.op_id.clone());
                }
                acked_op_ids.insert(op.op_id.clone());
                // Simulate process restart: volatile_mem wiped, restored from durable_store
                volatile_mem = durable_store.clone();
                recovery_ticks.push(base_recovery_ticks);
                if !pin.persistence_mode.is_durable() {
                    acknowledged_survived_restart = false;
                }
                fault_events.push(FaultObservationEvent {
                    seq,
                    op_id: op.op_id.clone(),
                    fault: op.fault,
                    outcome_note: if pin.persistence_mode.is_durable() {
                        "restarted process recovered committed state from durable store".into()
                    } else {
                        "in-memory volatile state lost acknowledged update across restart".into()
                    },
                });
            }
            DurableFaultInjection::RestartAfterDurableCommitBeforeAck => {
                seq += 1;
                // Commit happens first if durable, then crash BEFORE ack reaches client
                if pin.persistence_mode.is_durable()
                    && pin.ack_boundary == AckBoundary::PostDurableCommit
                {
                    if committed_op_ids.insert(op.op_id.clone()) {
                        *durable_store.entry(op.key.clone()).or_insert(0) += op.delta;
                    }
                } else if pin.ack_boundary == AckBoundary::QueueAcceptanceOnly {
                    // Queue-acceptance acked before durable commit, then lost on crash!
                    acked_op_ids.insert(op.op_id.clone());
                    acknowledged_survived_restart = false;
                    uncertain_reconciled_ok = false;
                }
                volatile_mem = durable_store.clone();
                recovery_ticks.push(base_recovery_ticks + 2);
                fault_events.push(FaultObservationEvent {
                    seq,
                    op_id: op.op_id.clone(),
                    fault: op.fault,
                    outcome_note: if pin.persistence_mode.is_durable()
                        && pin.ack_boundary == AckBoundary::PostDurableCommit
                    {
                        "uncertain outcome committed before crash; subsequent retry deduplicated cleanly".into()
                    } else {
                        "non-durable or queue-ack adapter lost state across pre-ack crash".into()
                    },
                });
            }
            DurableFaultInjection::RestartAfterReceiptBeforeCommit => {
                seq += 1;
                if pin.ack_boundary == AckBoundary::QueueAcceptanceOnly {
                    acked_op_ids.insert(op.op_id.clone());
                    acknowledged_survived_restart = false;
                    uncertain_reconciled_ok = false;
                }
                // Process restarts before commit; durable store unaffected; retry will commit cleanly
                volatile_mem = durable_store.clone();
                recovery_ticks.push(base_recovery_ticks + 1);
                fault_events.push(FaultObservationEvent {
                    seq,
                    op_id: op.op_id.clone(),
                    fault: op.fault,
                    outcome_note: "pre-commit restart left durable store clean; retry commits once"
                        .into(),
                });
            }
        }
    }

    // Final restart & readback verification
    volatile_mem = durable_store.clone();
    let final_readback_matches = volatile_mem == expected_state;
    if !final_readback_matches && pin.persistence_mode.is_durable() {
        duplicate_idempotent_ok = false;
    }

    let semantic_contract_passed = acknowledged_survived_restart
        && duplicate_idempotent_ok
        && uncertain_reconciled_ok
        && final_readback_matches
        && pin.persistence_mode.is_durable()
        && pin.ack_boundary == AckBoundary::PostDurableCommit;

    DurableAdapterEvaluation {
        pin,
        evidence_class: EvidenceClass::BoundedContractHarness,
        planned_op_invocations: workload.len(),
        unique_planned_ops: expected_unique.len(),
        unique_acknowledged_ops: acked_op_ids.len(),
        duplicate_ops_idempotent_ok: duplicate_idempotent_ok,
        uncertain_outcome_reconciled_ok: uncertain_reconciled_ok,
        acknowledged_survived_restart,
        final_readback_matches_authoritative: final_readback_matches,
        semantic_contract_passed,
        comparability_rejection_reasons: rejections,
        raw_op_latency_ticks,
        recovery_ticks,
        client_latency_ms: EvidenceValue::Unsupported {
            reason: "local contract harness reports logical ticks; live Molten/Golem daemons unavailable".into(),
        },
        completed_ops_per_sec: EvidenceValue::Unsupported {
            reason: "wall-clock throughput requires live matched single-host execution".into(),
        },
        host_resource_bytes: EvidenceValue::Unknown {
            reason: "device-free harness has no live host storage/RSS probe".into(),
        },
        fault_events,
    }
}

/// Check whether two adapter evaluations are admissible for a cross-runtime
/// timing comparison. Preserves Aspen's structural cross-runtime ranking guard.
pub fn validate_cross_runtime_comparability(
    a: &DurableAdapterEvaluation,
    b: &DurableAdapterEvaluation,
) -> Result<(), String> {
    if !a.comparable_for_timing() || !b.comparable_for_timing() {
        return Err("adapter failed semantic durability contract or comparability gates".into());
    }
    if a.raw_op_latency_ticks.is_empty() || b.raw_op_latency_ticks.is_empty() {
        return Err("missing raw latency samples forbid cross-runtime comparison".into());
    }
    if a.pin.workload_id != b.pin.workload_id
        || a.pin.storage_cohort_id != b.pin.storage_cohort_id
        || a.pin.preparation != b.pin.preparation
        || a.pin.concurrency != b.pin.concurrency
        || a.pin.repetitions != b.pin.repetitions
    {
        return Err(
            "incompatible workload, storage cohort, preparation, concurrency, or repetitions across arms"
                .into(),
        );
    }
    if !a.evidence_class.permits_physical_throughput_claim()
        || !b.evidence_class.permits_physical_throughput_claim()
    {
        return Err(
            "structural cross-runtime ranking rejected: contract harness ticks cannot rank live runtimes"
                .into(),
        );
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableBenchmarkSuiteReport {
    pub evidence_class: EvidenceClass,
    pub external_live_runtime: EvidenceClass,
    pub failure_model_scope: String,
    pub later_comparator_pointer_note: String,
    pub adapter_evaluations: Vec<DurableAdapterEvaluation>,
    pub negative_controls_rejected: bool,
    pub substituted_artifact_rejected: bool,
    pub hidden_warm_state_rejected: bool,
    pub cross_runtime_ranking_guard_enforced: bool,
    pub authority_disclaimer: String,
}

pub fn run_durable_benchmark_suite() -> Result<DurableBenchmarkSuiteReport, String> {
    let workload = common_durable_workload();
    let molten_digest = sha256_hex(b"molten-adapter-bc8c7529-contract-v1");
    let golem_digest = sha256_hex(b"golem-v1.6-adapter-contract-v1");
    let volatile_digest = sha256_hex(b"in-memory-volatile-control-v1");
    let queue_ack_digest = sha256_hex(b"queue-acceptance-ack-control-v1");

    let molten_cold = evaluate_durable_adapter(
        DurableAdapterPin {
            adapter_id: "molten-fsync-cold".into(),
            system_name: "molten".into(),
            source_revision: "bc8c75292821d4aa2a3c5de183a38f2de82ffae5".into(),
            adapter_config: "molten-single-host-fsync-v1".into(),
            retry_idempotency_policy: "client-op-id-dedup-exact-once-v1".into(),
            measurement_limits: "max_ops=64,max_restarts=4,horizon_ticks=256".into(),
            fault_schedule_id: "mid-batch+post-commit-pre-ack+pre-commit-restart-v1".into(),
            artifact_digest_expected: molten_digest.clone(),
            artifact_digest_observed: molten_digest.clone(),
            persistence_mode: PersistenceFlushMode::FsyncDurable,
            ack_boundary: AckBoundary::PostDurableCommit,
            storage_cohort_id: "single-host-local-nvme-cohort-v1".into(),
            workload_id: "keyed-state-durable-ops-v1".into(),
            preparation: PreparationMode::Cold,
            hidden_warm_state_detected: false,
            concurrency: 1,
            repetitions: 3,
        },
        &workload,
        5,
        8,
    );

    let golem_cold = evaluate_durable_adapter(
        DurableAdapterPin {
            adapter_id: "golem-wal-cold".into(),
            system_name: "golem-v1.6-ref".into(),
            source_revision: "golem-v1.6-durable-execution-pinned-contract".into(),
            adapter_config: "golem-v1.6-single-host-wal-v1".into(),
            retry_idempotency_policy: "client-op-id-dedup-exact-once-v1".into(),
            measurement_limits: "max_ops=64,max_restarts=4,horizon_ticks=256".into(),
            fault_schedule_id: "mid-batch+post-commit-pre-ack+pre-commit-restart-v1".into(),
            artifact_digest_expected: golem_digest.clone(),
            artifact_digest_observed: golem_digest.clone(),
            persistence_mode: PersistenceFlushMode::WriteAheadLogDurable,
            ack_boundary: AckBoundary::PostDurableCommit,
            storage_cohort_id: "single-host-local-nvme-cohort-v1".into(),
            workload_id: "keyed-state-durable-ops-v1".into(),
            preparation: PreparationMode::Cold,
            hidden_warm_state_detected: false,
            concurrency: 1,
            repetitions: 3,
        },
        &workload,
        6,
        9,
    );

    // Separate declared-warm preparation cohort (never mixed with cold)
    let molten_warm = evaluate_durable_adapter(
        DurableAdapterPin {
            adapter_id: "molten-fsync-declared-warm".into(),
            system_name: "molten".into(),
            source_revision: "bc8c75292821d4aa2a3c5de183a38f2de82ffae5".into(),
            adapter_config: "molten-single-host-fsync-warm-v1".into(),
            retry_idempotency_policy: "client-op-id-dedup-exact-once-v1".into(),
            measurement_limits: "max_ops=64,max_restarts=4,horizon_ticks=256".into(),
            fault_schedule_id: "mid-batch+post-commit-pre-ack+pre-commit-restart-v1".into(),
            artifact_digest_expected: molten_digest.clone(),
            artifact_digest_observed: molten_digest,
            persistence_mode: PersistenceFlushMode::FsyncDurable,
            ack_boundary: AckBoundary::PostDurableCommit,
            storage_cohort_id: "single-host-local-nvme-cohort-v1".into(),
            workload_id: "keyed-state-durable-ops-v1".into(),
            preparation: PreparationMode::DeclaredWarm,
            hidden_warm_state_detected: false,
            concurrency: 1,
            repetitions: 3,
        },
        &workload,
        4,
        7,
    );

    // Negative control 1: in-memory volatile baseline
    let volatile_control = evaluate_durable_adapter(
        DurableAdapterPin {
            adapter_id: "neg-control-in-memory-volatile".into(),
            system_name: "volatile-control".into(),
            source_revision: "control-volatile-v1".into(),
            adapter_config: "volatile-ram-only-control-v1".into(),
            retry_idempotency_policy: "client-op-id-dedup-exact-once-v1".into(),
            measurement_limits: "max_ops=64,max_restarts=4,horizon_ticks=256".into(),
            fault_schedule_id: "mid-batch+post-commit-pre-ack+pre-commit-restart-v1".into(),
            artifact_digest_expected: volatile_digest.clone(),
            artifact_digest_observed: volatile_digest,
            persistence_mode: PersistenceFlushMode::InMemoryVolatile,
            ack_boundary: AckBoundary::PostDurableCommit,
            storage_cohort_id: "single-host-local-nvme-cohort-v1".into(),
            workload_id: "keyed-state-durable-ops-v1".into(),
            preparation: PreparationMode::Cold,
            hidden_warm_state_detected: false,
            concurrency: 1,
            repetitions: 3,
        },
        &workload,
        1,
        1,
    );

    // Negative control 2: queue-acceptance acknowledgement substituted for durable commit
    let queue_ack_control = evaluate_durable_adapter(
        DurableAdapterPin {
            adapter_id: "neg-control-queue-acceptance-ack".into(),
            system_name: "queue-ack-control".into(),
            source_revision: "control-queue-ack-v1".into(),
            adapter_config: "queue-accept-ack-control-v1".into(),
            retry_idempotency_policy: "client-op-id-dedup-exact-once-v1".into(),
            measurement_limits: "max_ops=64,max_restarts=4,horizon_ticks=256".into(),
            fault_schedule_id: "mid-batch+post-commit-pre-ack+pre-commit-restart-v1".into(),
            artifact_digest_expected: queue_ack_digest.clone(),
            artifact_digest_observed: queue_ack_digest,
            persistence_mode: PersistenceFlushMode::FsyncDurable,
            ack_boundary: AckBoundary::QueueAcceptanceOnly,
            storage_cohort_id: "single-host-local-nvme-cohort-v1".into(),
            workload_id: "keyed-state-durable-ops-v1".into(),
            preparation: PreparationMode::Cold,
            hidden_warm_state_detected: false,
            concurrency: 1,
            repetitions: 3,
        },
        &workload,
        2,
        2,
    );

    // Additional rejection controls: substituted artifact & hidden warm state
    let mut bad_art_pin = golem_cold.pin.clone();
    bad_art_pin.adapter_id = "neg-control-substituted-artifact".into();
    bad_art_pin.artifact_digest_observed = sha256_hex(b"tampered-adapter-binary");
    let bad_art_eval = evaluate_durable_adapter(bad_art_pin, &workload, 6, 9);

    let mut hidden_warm_pin = molten_cold.pin.clone();
    hidden_warm_pin.adapter_id = "neg-control-hidden-warm-state".into();
    hidden_warm_pin.hidden_warm_state_detected = true;
    let hidden_warm_eval = evaluate_durable_adapter(hidden_warm_pin, &workload, 3, 5);

    let negative_controls_rejected = !volatile_control.semantic_contract_passed
        && !volatile_control.comparable_for_timing()
        && !queue_ack_control.semantic_contract_passed
        && !queue_ack_control.comparable_for_timing();
    let substituted_artifact_rejected = !bad_art_eval.comparable_for_timing();
    let hidden_warm_state_rejected = !hidden_warm_eval.comparable_for_timing();
    let cross_runtime_ranking_guard_enforced =
        validate_cross_runtime_comparability(&molten_cold, &golem_cold).is_err();

    Ok(DurableBenchmarkSuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_live_runtime: EvidenceClass::UnavailableExternalRuntime,
        failure_model_scope: "Single-host process-restart durability scope ONLY. Process-restart evidence does NOT establish power-loss durability, disk-controller flush safety, or cross-host failover (Aspen #20 prerequisite for cross-host).".into(),
        later_comparator_pointer_note: "Rivet + Pi Durable is noted only as a later-comparator pointer (systems-lab#28, two-worker scope) and is explicitly NOT added as a third arm to this single-host Molten–Golem contract.".into(),
        adapter_evaluations: vec![
            molten_cold,
            golem_cold,
            molten_warm,
            volatile_control,
            queue_ack_control,
            bad_art_eval,
            hidden_warm_eval,
        ],
        negative_controls_rejected,
        substituted_artifact_rejected,
        hidden_warm_state_rejected,
        cross_runtime_ranking_guard_enforced,
        authority_disclaimer: "Benchmark success grants no execution, release admission, universal correctness, or general performance claim; Molten retains execution, durability, recovery, and acceptance authority.".into(),
    })
}

impl DurableBenchmarkSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "schema",
                JsonValue::str("systems-lab.issue11.durable-benchmark.v1"),
            ),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_live_runtime",
                JsonValue::str(self.external_live_runtime.as_str()),
            ),
            (
                "failure_model_scope",
                JsonValue::str(&self.failure_model_scope),
            ),
            (
                "later_comparator_pointer_note",
                JsonValue::str(&self.later_comparator_pointer_note),
            ),
            (
                "negative_controls_rejected",
                JsonValue::Bool(self.negative_controls_rejected),
            ),
            (
                "substituted_artifact_rejected",
                JsonValue::Bool(self.substituted_artifact_rejected),
            ),
            (
                "hidden_warm_state_rejected",
                JsonValue::Bool(self.hidden_warm_state_rejected),
            ),
            (
                "cross_runtime_ranking_guard_enforced",
                JsonValue::Bool(self.cross_runtime_ranking_guard_enforced),
            ),
            (
                "adapter_evaluations",
                JsonValue::Array(
                    self.adapter_evaluations
                        .iter()
                        .map(DurableAdapterEvaluation::to_json)
                        .collect(),
                ),
            ),
            (
                "authority_disclaimer",
                JsonValue::str(&self.authority_disclaimer),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #11: Molten–Golem Matched-Durability Benchmark\n\n\
             - **Local execution class**: `bounded_contract_harness`\n\
             - **Live Molten/Golem deployments**: `unavailable_external_runtime` (zero live ops/sec ranking)\n\
             - **Failure model**: Single-host process-restart scope ONLY (does NOT establish power-loss or cross-host durability)\n\n\
             ## Adapter Semantic & Comparability Matrix\n\n\
             | Adapter | Persistence | Ack boundary | Prep | Semantic pass | Survived restart | Readback match | Comparable |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for ev in &self.adapter_evaluations {
            writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` | {} | {} | {} | {} |",
                ev.pin.adapter_id,
                ev.pin.persistence_mode.as_str(),
                ev.pin.ack_boundary.as_str(),
                ev.pin.preparation.as_str(),
                ev.semantic_contract_passed,
                ev.acknowledged_survived_restart,
                ev.final_readback_matches_authoritative,
                ev.comparable_for_timing()
            )
            .expect("String write");
        }
        out
    }
}
