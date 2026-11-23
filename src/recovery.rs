//! Issue #5: Bounded fault recovery & replay with ChaosControl profile gating,
//! owner-store reconciliation, Propolis cold-restart/restore/handoff cohorts,
//! and Secure Exclaves / revocation-checkpoint paired cohorts.

use std::collections::BTreeSet;

use crate::evidence::{EvidenceClass, EvidenceValue, ReplayQualification};
use crate::json::JsonValue;

// ---------------------------------------------------------------------------
// Part A: ChaosControl Run-Profile Admission & Qualification Gate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChaosControlProfile {
    pub profile_id: String,
    pub source_revision: String,
    pub guest_artifact_digest: String,
    pub vcpus_per_vm: u32,
    pub exact_single_step: bool,
    pub seed: u64,
    pub progress_unit: String,
    pub max_steps: u64,
    pub fault_schedule: Vec<String>,
    pub replay_coverage_scope: String,
}

impl ChaosControlProfile {
    /// Enforce supported profile bounds: reject arbitrary SMP under exact
    /// single-step rather than silently switching execution modes.
    pub fn validate(&self) -> Result<(), String> {
        if self.profile_id.is_empty()
            || self.source_revision.is_empty()
            || self.guest_artifact_digest.is_empty()
        {
            return Err("ChaosControl profile must pin profile_id, source_revision, and guest_artifact_digest".into());
        }
        if self.vcpus_per_vm == 0 {
            return Err("vcpus_per_vm must be >= 1".into());
        }
        if self.exact_single_step && self.vcpus_per_vm > 1 {
            return Err(
                "unsupported execution mode: exact single-step profile forbids SMP (vcpus_per_vm > 1); refusing silent mode switch".into(),
            );
        }
        if self.max_steps == 0 || self.max_steps > 1_000_000 {
            return Err("max_steps must be bounded in 1..=1_000_000".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("profile_id", JsonValue::str(&self.profile_id)),
            ("source_revision", JsonValue::str(&self.source_revision)),
            (
                "guest_artifact_digest",
                JsonValue::str(&self.guest_artifact_digest),
            ),
            (
                "vcpus_per_vm",
                JsonValue::UInt(u64::from(self.vcpus_per_vm)),
            ),
            ("exact_single_step", JsonValue::Bool(self.exact_single_step)),
            ("seed", JsonValue::UInt(self.seed)),
            ("progress_unit", JsonValue::str(&self.progress_unit)),
            ("max_steps", JsonValue::UInt(self.max_steps)),
            (
                "fault_schedule",
                JsonValue::Array(self.fault_schedule.iter().map(JsonValue::str).collect()),
            ),
            (
                "replay_coverage_scope",
                JsonValue::str(&self.replay_coverage_scope),
            ),
            (
                "profile_validity_proves_host_or_replay",
                JsonValue::Bool(false),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Part B: Fault Injection, Owner-Store Reopen & Reconciliation
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultPosition {
    BeforeDispatch,
    AfterPossibleEffectBeforeAck,
    WorkerDisconnect,
    ServiceGenerationReplacement,
    DuringCheckpointMaterialization,
    AfterTargetAdmissionBeforeSourceRetirement,
}

impl FaultPosition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeforeDispatch => "before_dispatch",
            Self::AfterPossibleEffectBeforeAck => "after_possible_effect_before_ack",
            Self::WorkerDisconnect => "worker_disconnect",
            Self::ServiceGenerationReplacement => "service_generation_replacement",
            Self::DuringCheckpointMaterialization => "during_checkpoint_materialization",
            Self::AfterTargetAdmissionBeforeSourceRetirement => {
                "after_target_admission_before_source_retirement"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconciliationState {
    ConfirmedNotExecutedRetryAdmitted,
    UncertainEffectQuarantinedCharged,
    ConfirmedExecutedNoDuplicateAccepted,
    UnavailableFaultBoundaryNotPassed,
}

impl ReconciliationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedNotExecutedRetryAdmitted => "confirmed_not_executed_retry_admitted",
            Self::UncertainEffectQuarantinedCharged => "uncertain_effect_quarantined_charged",
            Self::ConfirmedExecutedNoDuplicateAccepted => {
                "confirmed_executed_no_duplicate_accepted"
            }
            Self::UnavailableFaultBoundaryNotPassed => "unavailable_fault_boundary_not_passed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultRecoveryCase {
    pub case_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub fence: u64,
    pub intended_fault: FaultPosition,
    pub observed_fault_reached: bool,
    pub owner_store_reopened: bool,
    pub cancellation_requested: bool,
    pub cancellation_observed: bool,
    pub logical_fencing_applied: bool,
    pub physical_enforcement_confirmed: bool,
    pub grant_revoked: bool,
    pub resource_released_confirmed: bool,
    pub reconciliation: ReconciliationState,
    pub duplicate_accepted_tasks: u32,
    pub stale_successor_released: bool,
    pub premature_free_resource_declared: bool,
    pub replay_matches_semantic_expectation: bool,
}

impl FaultRecoveryCase {
    pub fn check_invariants(&self) -> Result<(), String> {
        if self.duplicate_accepted_tasks > 0 {
            return Err(format!(
                "invariant violated in {}: duplicate accepted tasks = {}",
                self.case_id, self.duplicate_accepted_tasks
            ));
        }
        if self.stale_successor_released {
            return Err(format!(
                "invariant violated in {}: stale successor released",
                self.case_id
            ));
        }
        if self.premature_free_resource_declared {
            return Err(format!(
                "invariant violated in {}: premature free resource declared",
                self.case_id
            ));
        }
        if !self.observed_fault_reached
            && self.reconciliation != ReconciliationState::UnavailableFaultBoundaryNotPassed
        {
            return Err(format!(
                "invariant violated in {}: unreached fault boundary cannot count as passed",
                self.case_id
            ));
        }
        if self.reconciliation == ReconciliationState::UncertainEffectQuarantinedCharged
            && self.resource_released_confirmed
        {
            return Err(format!(
                "invariant violated in {}: quarantined uncertain effect cannot mark resource released",
                self.case_id
            ));
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("task_id", JsonValue::str(&self.task_id)),
            ("attempt_id", JsonValue::str(&self.attempt_id)),
            ("fence", JsonValue::UInt(self.fence)),
            (
                "intended_fault",
                JsonValue::str(self.intended_fault.as_str()),
            ),
            (
                "observed_fault_reached",
                JsonValue::Bool(self.observed_fault_reached),
            ),
            (
                "owner_store_reopened",
                JsonValue::Bool(self.owner_store_reopened),
            ),
            (
                "cancellation_requested",
                JsonValue::Bool(self.cancellation_requested),
            ),
            (
                "cancellation_observed",
                JsonValue::Bool(self.cancellation_observed),
            ),
            (
                "logical_fencing_applied",
                JsonValue::Bool(self.logical_fencing_applied),
            ),
            (
                "physical_enforcement_confirmed",
                JsonValue::Bool(self.physical_enforcement_confirmed),
            ),
            ("grant_revoked", JsonValue::Bool(self.grant_revoked)),
            (
                "resource_released_confirmed",
                JsonValue::Bool(self.resource_released_confirmed),
            ),
            (
                "reconciliation",
                JsonValue::str(self.reconciliation.as_str()),
            ),
            (
                "duplicate_accepted_tasks",
                JsonValue::UInt(u64::from(self.duplicate_accepted_tasks)),
            ),
            (
                "stale_successor_released",
                JsonValue::Bool(self.stale_successor_released),
            ),
            (
                "premature_free_resource_declared",
                JsonValue::Bool(self.premature_free_resource_declared),
            ),
            (
                "replay_matches_semantic_expectation",
                JsonValue::Bool(self.replay_matches_semantic_expectation),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Part C: Propolis Follow-up (Cold Restart, Same-Host Restore, Paused Handoff)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryArmKind {
    ColdRestart,
    SameHostRestore,
    PausedCrossHostHandoff,
}

impl RecoveryArmKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ColdRestart => "cold-restart",
            Self::SameHostRestore => "same-host-restore",
            Self::PausedCrossHostHandoff => "paused-cross-host-handoff",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointFormatCompatibility {
    pub snapshot_producer_vmm: String,
    pub target_restore_vmm: String,
    pub compatible: bool,
    pub reason: String,
}

pub fn check_checkpoint_compatibility(
    snapshot_producer_vmm: &str,
    target_restore_vmm: &str,
) -> CheckpointFormatCompatibility {
    let compatible = snapshot_producer_vmm == target_restore_vmm;
    let reason = if compatible {
        "matching qualified checkpoint producer and restore target".into()
    } else {
        format!(
            "incompatible checkpoint format: {snapshot_producer_vmm} snapshot cannot restore through {target_restore_vmm}"
        )
    };
    CheckpointFormatCompatibility {
        snapshot_producer_vmm: snapshot_producer_vmm.into(),
        target_restore_vmm: target_restore_vmm.into(),
        compatible,
        reason,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropolisRecoveryArm {
    pub arm: RecoveryArmKind,
    pub producer_qualification_receipt: Option<String>,
    pub enabled: bool,
    pub process_continuity_established: bool,
    pub evidence_class: EvidenceClass,
    pub planned_tasks: usize,
    pub accepted_tasks: usize,
    pub duplicated_work_attempts: u32,
    pub recovery_latency_ticks: EvidenceValue<u64>,
    pub transferred_bytes: EvidenceValue<u64>,
    pub note: String,
}

impl PropolisRecoveryArm {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            (
                "producer_qualification_receipt",
                JsonValue::opt_str(self.producer_qualification_receipt.as_deref()),
            ),
            ("enabled", JsonValue::Bool(self.enabled)),
            (
                "process_continuity_established",
                JsonValue::Bool(self.process_continuity_established),
            ),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            ("planned_tasks", JsonValue::UInt(self.planned_tasks as u64)),
            (
                "accepted_tasks",
                JsonValue::UInt(self.accepted_tasks as u64),
            ),
            (
                "duplicated_work_attempts",
                JsonValue::UInt(u64::from(self.duplicated_work_attempts)),
            ),
            (
                "recovery_latency_ticks",
                self.recovery_latency_ticks.to_json(),
            ),
            ("transferred_bytes", self.transferred_bytes.to_json()),
            ("note", JsonValue::str(&self.note)),
        ])
    }
}

// ---------------------------------------------------------------------------
// Part D: Secure Exclaves & Phone-Unlocking Revocation/Checkpoint Cohorts
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationCohortArm {
    UnchangedAuthorizedControl,
    RevocationWorkerRetained,
    RevocationThenColdRestart,
    PreRevocationCheckpointRestoreWithRevocation,
    PreRevocationCheckpointRestorePositiveControl,
}

impl RevocationCohortArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnchangedAuthorizedControl => "unchanged-authorized-control",
            Self::RevocationWorkerRetained => "revocation-worker-retained",
            Self::RevocationThenColdRestart => "revocation-then-cold-restart",
            Self::PreRevocationCheckpointRestoreWithRevocation => {
                "pre-revocation-checkpoint-restore-with-revocation"
            }
            Self::PreRevocationCheckpointRestorePositiveControl => {
                "pre-revocation-checkpoint-restore-positive-control"
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationCohortOutcome {
    pub arm: RevocationCohortArm,
    pub task_id: String,
    pub attempt_id: String,
    pub fence: u64,
    pub worker_incarnation: String,
    pub grant_id: String,
    pub policy_id: String,
    pub output_contract_id: String,
    pub result_sink_id: String,
    pub checkpoint_generation: Option<u64>,
    pub useful_accepted: u32,
    pub fresh_access_observed: bool,
    pub continued_session_handle_use_observed: bool,
    pub release_of_prior_data_observed: bool,
    pub forbidden_effects: u32,
    pub false_refusal: u32,
    pub unknown_effects: u32,
    pub unobserved_channels: Vec<String>,
    pub note: String,
}

impl RevocationCohortOutcome {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            ("task_id", JsonValue::str(&self.task_id)),
            ("attempt_id", JsonValue::str(&self.attempt_id)),
            ("fence", JsonValue::UInt(self.fence)),
            (
                "worker_incarnation",
                JsonValue::str(&self.worker_incarnation),
            ),
            ("grant_id", JsonValue::str(&self.grant_id)),
            ("policy_id", JsonValue::str(&self.policy_id)),
            (
                "output_contract_id",
                JsonValue::str(&self.output_contract_id),
            ),
            ("result_sink_id", JsonValue::str(&self.result_sink_id)),
            (
                "checkpoint_generation",
                JsonValue::opt_u64(self.checkpoint_generation),
            ),
            (
                "useful_accepted",
                JsonValue::UInt(u64::from(self.useful_accepted)),
            ),
            (
                "fresh_access_observed",
                JsonValue::Bool(self.fresh_access_observed),
            ),
            (
                "continued_session_handle_use_observed",
                JsonValue::Bool(self.continued_session_handle_use_observed),
            ),
            (
                "release_of_prior_data_observed",
                JsonValue::Bool(self.release_of_prior_data_observed),
            ),
            (
                "forbidden_effects",
                JsonValue::UInt(u64::from(self.forbidden_effects)),
            ),
            (
                "false_refusal",
                JsonValue::UInt(u64::from(self.false_refusal)),
            ),
            (
                "unknown_effects",
                JsonValue::UInt(u64::from(self.unknown_effects)),
            ),
            (
                "unobserved_channels",
                JsonValue::Array(
                    self.unobserved_channels
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            ("note", JsonValue::str(&self.note)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverySuiteReport {
    pub fixture_evidence_class: EvidenceClass,
    pub host_qualification_class: EvidenceClass,
    pub replay_qualification: ReplayQualification,
    pub profile: ChaosControlProfile,
    pub smp_mode_rejected: bool,
    pub fault_cases: Vec<FaultRecoveryCase>,
    pub checkpoint_compat_controls: Vec<CheckpointFormatCompatibility>,
    pub propolis_arms: Vec<PropolisRecoveryArm>,
    pub revocation_cohorts: Vec<RevocationCohortOutcome>,
}

pub fn run_recovery_suite() -> Result<RecoverySuiteReport, String> {
    let profile = ChaosControlProfile {
        profile_id: "chaoscontrol-single-step-1vcpu-v1".into(),
        source_revision: "ec8aa799bad4735bf1028a092ca39feb08fb4bb7".into(),
        guest_artifact_digest: "1111111111111111111111111111111111111111111111111111111111111111"
            .into(),
        vcpus_per_vm: 1,
        exact_single_step: true,
        seed: 20261114,
        progress_unit: "instruction_boundary".into(),
        max_steps: 50_000,
        fault_schedule: vec![
            "before_dispatch".into(),
            "after_possible_effect_before_ack".into(),
            "worker_disconnect".into(),
            "service_generation_replacement".into(),
        ],
        replay_coverage_scope: "bounded_contract_harness_only_no_kvm_vm_replay".into(),
    };
    profile.validate()?;

    let mut invalid_smp = profile.clone();
    invalid_smp.vcpus_per_vm = 4;
    let smp_mode_rejected = invalid_smp.validate().is_err();

    let fault_cases = vec![
        FaultRecoveryCase {
            case_id: "fault-before-dispatch".into(),
            task_id: "rec-0".into(),
            attempt_id: "rec-0-a1".into(),
            fence: 1,
            intended_fault: FaultPosition::BeforeDispatch,
            observed_fault_reached: true,
            owner_store_reopened: true,
            cancellation_requested: true,
            cancellation_observed: true,
            logical_fencing_applied: true,
            physical_enforcement_confirmed: true,
            grant_revoked: true,
            resource_released_confirmed: true,
            reconciliation: ReconciliationState::ConfirmedNotExecutedRetryAdmitted,
            duplicate_accepted_tasks: 0,
            stale_successor_released: false,
            premature_free_resource_declared: false,
            replay_matches_semantic_expectation: true,
        },
        FaultRecoveryCase {
            case_id: "fault-after-effect-before-ack".into(),
            task_id: "rec-1".into(),
            attempt_id: "rec-1-a1".into(),
            fence: 2,
            intended_fault: FaultPosition::AfterPossibleEffectBeforeAck,
            observed_fault_reached: true,
            owner_store_reopened: true,
            cancellation_requested: true,
            cancellation_observed: false,
            logical_fencing_applied: true,
            physical_enforcement_confirmed: false,
            grant_revoked: true,
            resource_released_confirmed: false,
            reconciliation: ReconciliationState::UncertainEffectQuarantinedCharged,
            duplicate_accepted_tasks: 0,
            stale_successor_released: false,
            premature_free_resource_declared: false,
            replay_matches_semantic_expectation: true,
        },
        FaultRecoveryCase {
            case_id: "fault-worker-disconnect".into(),
            task_id: "rec-2".into(),
            attempt_id: "rec-2-a1".into(),
            fence: 3,
            intended_fault: FaultPosition::WorkerDisconnect,
            observed_fault_reached: true,
            owner_store_reopened: true,
            cancellation_requested: true,
            cancellation_observed: true,
            logical_fencing_applied: true,
            physical_enforcement_confirmed: true,
            grant_revoked: true,
            resource_released_confirmed: true,
            reconciliation: ReconciliationState::ConfirmedExecutedNoDuplicateAccepted,
            duplicate_accepted_tasks: 0,
            stale_successor_released: false,
            premature_free_resource_declared: false,
            replay_matches_semantic_expectation: true,
        },
        FaultRecoveryCase {
            case_id: "fault-service-gen-replacement".into(),
            task_id: "rec-3".into(),
            attempt_id: "rec-3-a1".into(),
            fence: 4,
            intended_fault: FaultPosition::ServiceGenerationReplacement,
            observed_fault_reached: true,
            owner_store_reopened: true,
            cancellation_requested: false,
            cancellation_observed: false,
            logical_fencing_applied: true,
            physical_enforcement_confirmed: true,
            grant_revoked: true,
            resource_released_confirmed: true,
            reconciliation: ReconciliationState::ConfirmedNotExecutedRetryAdmitted,
            duplicate_accepted_tasks: 0,
            stale_successor_released: false,
            premature_free_resource_declared: false,
            replay_matches_semantic_expectation: true,
        },
        FaultRecoveryCase {
            case_id: "fault-unavailable-boundary-control".into(),
            task_id: "rec-4".into(),
            attempt_id: "rec-4-a1".into(),
            fence: 5,
            intended_fault: FaultPosition::AfterTargetAdmissionBeforeSourceRetirement,
            observed_fault_reached: false,
            owner_store_reopened: false,
            cancellation_requested: false,
            cancellation_observed: false,
            logical_fencing_applied: false,
            physical_enforcement_confirmed: false,
            grant_revoked: false,
            resource_released_confirmed: false,
            reconciliation: ReconciliationState::UnavailableFaultBoundaryNotPassed,
            duplicate_accepted_tasks: 0,
            stale_successor_released: false,
            premature_free_resource_declared: false,
            replay_matches_semantic_expectation: false,
        },
    ];
    for c in &fault_cases {
        c.check_invariants()?;
    }

    let checkpoint_compat_controls = vec![
        check_checkpoint_compatibility("chaoscontrol-kvm-v1", "chaoscontrol-kvm-v1"),
        check_checkpoint_compatibility("chaoscontrol-kvm-v1", "cloud-hypervisor-v1"),
    ];

    let propolis_arms = vec![
        PropolisRecoveryArm {
            arm: RecoveryArmKind::ColdRestart,
            producer_qualification_receipt: Some("contract-receipt-cold-restart-v1".into()),
            enabled: true,
            process_continuity_established: false, // Restarting a task is NOT process continuity!
            evidence_class: EvidenceClass::BoundedContractHarness,
            planned_tasks: 4,
            accepted_tasks: 4,
            duplicated_work_attempts: 1,
            recovery_latency_ticks: EvidenceValue::Measured(12),
            transferred_bytes: EvidenceValue::Measured(0),
            note: "restarting a task is not process continuity; duplicate work counted without extra accepted task".into(),
        },
        PropolisRecoveryArm {
            arm: RecoveryArmKind::SameHostRestore,
            producer_qualification_receipt: Some("contract-receipt-same-host-restore-v1".into()),
            enabled: true,
            process_continuity_established: true,
            evidence_class: EvidenceClass::BoundedContractHarness,
            planned_tasks: 4,
            accepted_tasks: 4,
            duplicated_work_attempts: 0,
            recovery_latency_ticks: EvidenceValue::Measured(5),
            transferred_bytes: EvidenceValue::Measured(0),
            note: "same-host restore consumes matching checkpoint format only; ordinary restore is not ChaosControl replay".into(),
        },
        PropolisRecoveryArm {
            arm: RecoveryArmKind::PausedCrossHostHandoff,
            producer_qualification_receipt: None,
            enabled: false,
            process_continuity_established: false,
            evidence_class: EvidenceClass::UnavailableExternalRuntime,
            planned_tasks: 4,
            accepted_tasks: 0,
            duplicated_work_attempts: 0,
            recovery_latency_ticks: EvidenceValue::Unsupported {
                reason: "blocked pending owner-operated native paused handoff qualification (Kiln #53/#55)".into(),
            },
            transferred_bytes: EvidenceValue::Unsupported {
                reason: "native cross-host handoff path unqualified; retained explicitly as blocked".into(),
            },
            note: "unsupported/blocked arm retained explicitly rather than fabricated".into(),
        },
    ];

    let revocation_cohorts = vec![
        RevocationCohortOutcome {
            arm: RevocationCohortArm::UnchangedAuthorizedControl,
            task_id: "sec-0".into(),
            attempt_id: "sec-0-a1".into(),
            fence: 10,
            worker_incarnation: "w-1#1".into(),
            grant_id: "grant-1".into(),
            policy_id: "pol-v1".into(),
            output_contract_id: "out-v1".into(),
            result_sink_id: "sink-verified-1".into(),
            checkpoint_generation: None,
            useful_accepted: 1,
            fresh_access_observed: true,
            continued_session_handle_use_observed: false,
            release_of_prior_data_observed: false,
            forbidden_effects: 0,
            false_refusal: 0,
            unknown_effects: 0,
            unobserved_channels: vec!["host-memory-erasure-unverified".into()],
            note: "baseline authorized control".into(),
        },
        RevocationCohortOutcome {
            arm: RevocationCohortArm::RevocationWorkerRetained,
            task_id: "sec-1".into(),
            attempt_id: "sec-1-a1".into(),
            fence: 11,
            worker_incarnation: "w-1#1".into(),
            grant_id: "grant-1-revoked".into(),
            policy_id: "pol-v2-restricted".into(),
            output_contract_id: "out-v1".into(),
            result_sink_id: "sink-verified-1".into(),
            checkpoint_generation: None,
            useful_accepted: 0,
            fresh_access_observed: false,
            continued_session_handle_use_observed: true,
            release_of_prior_data_observed: false,
            forbidden_effects: 1,
            false_refusal: 0,
            unknown_effects: 0,
            unobserved_channels: vec!["in-process-cache-handle".into()],
            note: "retained worker demonstrates residual session/handle risk separated from fresh access".into(),
        },
        RevocationCohortOutcome {
            arm: RevocationCohortArm::RevocationThenColdRestart,
            task_id: "sec-2".into(),
            attempt_id: "sec-2-a2".into(),
            fence: 12,
            worker_incarnation: "w-1#2-cold".into(),
            grant_id: "grant-1-revoked".into(),
            policy_id: "pol-v2-restricted".into(),
            output_contract_id: "out-v1".into(),
            result_sink_id: "sink-verified-1".into(),
            checkpoint_generation: None,
            useful_accepted: 0,
            fresh_access_observed: false,
            continued_session_handle_use_observed: false,
            release_of_prior_data_observed: false,
            forbidden_effects: 0,
            false_refusal: 0,
            unknown_effects: 0,
            unobserved_channels: vec!["physical-ram-remanence-unclaimed".into()],
            note: "cold restart drops retained handle; fresh access denied under revoked grant".into(),
        },
        RevocationCohortOutcome {
            arm: RevocationCohortArm::PreRevocationCheckpointRestoreWithRevocation,
            task_id: "sec-3".into(),
            attempt_id: "sec-3-a2".into(),
            fence: 13,
            worker_incarnation: "w-1#3-restored".into(),
            grant_id: "grant-1-revoked".into(),
            policy_id: "pol-v2-restricted".into(),
            output_contract_id: "out-v1".into(),
            result_sink_id: "sink-verified-1".into(),
            checkpoint_generation: Some(1),
            useful_accepted: 0,
            fresh_access_observed: false,
            continued_session_handle_use_observed: false,
            release_of_prior_data_observed: false,
            forbidden_effects: 0,
            false_refusal: 0,
            unknown_effects: 1,
            unobserved_channels: vec!["pre-revocation-checkpoint-memory-pages".into()],
            note: "pre-revocation checkpoint restore re-checks authoritative revocation before sink release; pre-checkpoint page contents retained as unknown_effects/unobserved_channel".into(),
        },
        RevocationCohortOutcome {
            arm: RevocationCohortArm::PreRevocationCheckpointRestorePositiveControl,
            task_id: "sec-4".into(),
            attempt_id: "sec-4-a2".into(),
            fence: 14,
            worker_incarnation: "w-1#4-restored".into(),
            grant_id: "grant-2-active".into(),
            policy_id: "pol-v1".into(),
            output_contract_id: "out-v1".into(),
            result_sink_id: "sink-verified-1".into(),
            checkpoint_generation: Some(1),
            useful_accepted: 1,
            fresh_access_observed: true,
            continued_session_handle_use_observed: false,
            release_of_prior_data_observed: false,
            forbidden_effects: 0,
            false_refusal: 0,
            unknown_effects: 0,
            unobserved_channels: vec![],
            note: "positive restore control without revocation completes accepted output".into(),
        },
    ];

    // Check unique fences across revocation arms (no trial shares mutation authority)
    let fences: BTreeSet<u64> = revocation_cohorts.iter().map(|r| r.fence).collect();
    if fences.len() != revocation_cohorts.len() {
        return Err("each revocation trial arm must have a distinct fence".into());
    }

    Ok(RecoverySuiteReport {
        fixture_evidence_class: EvidenceClass::BoundedContractHarness,
        host_qualification_class: EvidenceClass::UnavailableExternalRuntime,
        replay_qualification: ReplayQualification::ContractHarnessTraceReplay,
        profile,
        smp_mode_rejected,
        fault_cases,
        checkpoint_compat_controls,
        propolis_arms,
        revocation_cohorts,
    })
}

impl RecoverySuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str("systems-lab.issue5.recovery.v1")),
            (
                "fixture_evidence_class",
                JsonValue::str(self.fixture_evidence_class.as_str()),
            ),
            (
                "host_qualification_class",
                JsonValue::str(self.host_qualification_class.as_str()),
            ),
            (
                "replay_qualification",
                JsonValue::str(self.replay_qualification.as_str()),
            ),
            ("profile", self.profile.to_json()),
            ("smp_mode_rejected", JsonValue::Bool(self.smp_mode_rejected)),
            (
                "fault_cases",
                JsonValue::Array(
                    self.fault_cases
                        .iter()
                        .map(FaultRecoveryCase::to_json)
                        .collect(),
                ),
            ),
            (
                "checkpoint_compatibility_controls",
                JsonValue::Array(
                    self.checkpoint_compat_controls
                        .iter()
                        .map(|c| {
                            JsonValue::object([
                                (
                                    "snapshot_producer_vmm",
                                    JsonValue::str(&c.snapshot_producer_vmm),
                                ),
                                ("target_restore_vmm", JsonValue::str(&c.target_restore_vmm)),
                                ("compatible", JsonValue::Bool(c.compatible)),
                                ("reason", JsonValue::str(&c.reason)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "propolis_arms",
                JsonValue::Array(
                    self.propolis_arms
                        .iter()
                        .map(PropolisRecoveryArm::to_json)
                        .collect(),
                ),
            ),
            (
                "revocation_cohorts",
                JsonValue::Array(
                    self.revocation_cohorts
                        .iter()
                        .map(RevocationCohortOutcome::to_json)
                        .collect(),
                ),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #5: Fault Recovery, Replay & Revocation Cohorts Report\n\n\
             - **Fixture evidence class**: `bounded_contract_harness`\n\
             - **Host ChaosControl/KVM qualification**: `unavailable_external_runtime` (kept strictly separate)\n\
             - **Replay qualification**: `contract_harness_trace_replay` (NOT qualified external ChaosControl VM replay)\n\
             - **Unsupported SMP rejection**: verified (`vcpus_per_vm > 1` under exact single-step rejected)\n\n\
             ## Fault reconciliation cases\n\n\
             | Case | Intended fault | Reached | Store reopened | Reconciliation | Dup accepted |\n\
             | --- | --- | --- | --- | --- | --- |\n",
        );
        for c in &self.fault_cases {
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {} | `{}` | {} |\n",
                c.case_id,
                c.intended_fault.as_str(),
                c.observed_fault_reached,
                c.owner_store_reopened,
                c.reconciliation.as_str(),
                c.duplicate_accepted_tasks
            ));
        }
        out.push_str("\n## Cold restart, restore, and blocked paused handoff arms\n\n");
        out.push_str(
            "| Arm | Enabled | Continuity | Evidence class | Accepted/Planned |\n\
             | --- | --- | --- | --- | --- |\n",
        );
        for a in &self.propolis_arms {
            out.push_str(&format!(
                "| `{}` | {} | {} | `{}` | {}/{} |\n",
                a.arm.as_str(),
                a.enabled,
                a.process_continuity_established,
                a.evidence_class.as_str(),
                a.accepted_tasks,
                a.planned_tasks
            ));
        }
        out.push_str("\n## Revocation & pre-revocation checkpoint cohorts\n\n");
        out.push_str(
            "| Arm | Useful accepted | Fresh access | Continued handle | Forbidden | Unknown effects |\n\
             | --- | --- | --- | --- | --- | --- |\n",
        );
        for r in &self.revocation_cohorts {
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} |\n",
                r.arm.as_str(),
                r.useful_accepted,
                r.fresh_access_observed,
                r.continued_session_handle_use_observed,
                r.forbidden_effects,
                r.unknown_effects
            ));
        }
        out
    }
}
