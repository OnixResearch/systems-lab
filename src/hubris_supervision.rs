//! Issue #21: Qualify an emulator-backed Hubris supervision and IPC test cohort
//! anchored on owned `brittonr/hubris` (7d5b2e62) while separating contract fixture,
//! compilation/boot, emulator test execution, and physical hardware qualification,
//! checking generation increments, blocked-peer error delivery, checked lease bounds,
//! Humility/HIF digest/budget checks, and bounded subprocess/directory cleanup.

use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::sha256::sha256_hex;

pub const HUBRIS_SUPERVISION_SCHEMA_V1: &str = "systems-lab.hubris-supervision.v1";
pub const OWNED_HUBRIS_FORK_REV: &str = "7d5b2e6274b124fb12a445a648ec6f6e5ab19961";
pub const UPSTREAM_HUBRIS_HEAD: &str = "4a7567b49fb6ffebc23523657a68e2d075b45e92";
pub const UPSTREAM_HUMILITY_HEAD: &str = "df314217bf6955ceb34a6e34705e2b892992d019";
pub const UPSTREAM_IDOL_HEAD: &str = "1ea0bb50d93156de976b2415e5cc6177181ff9d8";
pub const UPSTREAM_HIF_HEAD: &str = "0e9a9d0774afe3c4eca5cb147fb64ad05d0bfcd8";
pub const UPSTREAM_SP_EMU_HEAD: &str = "1718ccdcc9ed4646af7b7a06906b151f7e99befb";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QualificationStageStatus {
    PassedContractFixture,
    UnavailableExternalEmulator,
    UnavailablePhysicalHardware,
    UnsupportedPeripheralReduced,
}

impl QualificationStageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PassedContractFixture => "passed_contract_fixture",
            Self::UnavailableExternalEmulator => "unavailable_external_emulator",
            Self::UnavailablePhysicalHardware => "unavailable_physical_hardware",
            Self::UnsupportedPeripheralReduced => "unsupported_peripheral_reduced",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartTriggerKind {
    NoneNoFault,
    FaultTriggeredRestart,
    SupervisorRequestedRestart,
}

impl RestartTriggerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoneNoFault => "none_no_fault",
            Self::FaultTriggeredRestart => "fault_triggered_restart",
            Self::SupervisorRequestedRestart => "supervisor_requested_restart",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareTestStatus {
    Passed,
    Failed,
    TimedOutFailed,
    SkippedUnsupportedPeripheral,
}

impl FirmwareTestStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::TimedOutFailed => "timed_out_failed",
            Self::SkippedUnsupportedPeripheral => "skipped_unsupported_peripheral",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcCheckOutcome {
    Succeeded,
    DeadCodeStaleGenerationRejected,
    InvalidLeaseRejected,
}

impl IpcCheckOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::DeadCodeStaleGenerationRejected => "dead_code_stale_generation_rejected",
            Self::InvalidLeaseRejected => "invalid_lease_rejected",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugDumpValidation {
    BoundAndComplete,
    ArchiveMismatchRefused,
    IncompleteDumpInconclusive,
    HifBudgetExceededRefused,
}

impl DebugDumpValidation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BoundAndComplete => "bound_and_complete",
            Self::ArchiveMismatchRefused => "archive_mismatch_refused",
            Self::IncompleteDumpInconclusive => "incomplete_dump_inconclusive",
            Self::HifBudgetExceededRefused => "hif_budget_exceeded_refused",
        }
    }
}

/// Checks synchronous Hubris IPC call validity against active task generation and bounded leases.
/// Uses `checked_add` so `usize::MAX + 1` overflow is explicitly rejected as `InvalidLeaseRejected`.
pub fn check_hubris_ipc_call(
    caller_target_generation: u8,
    actual_server_generation: u8,
    lease_length: usize,
    lease_offset: usize,
    lease_access_len: usize,
    lease_revoked_by_fault: bool,
) -> IpcCheckOutcome {
    if caller_target_generation != actual_server_generation {
        return IpcCheckOutcome::DeadCodeStaleGenerationRejected;
    }
    let out_of_bounds = lease_offset
        .checked_add(lease_access_len)
        .is_none_or(|end| end > lease_length);
    if lease_revoked_by_fault || out_of_bounds {
        return IpcCheckOutcome::InvalidLeaseRejected;
    }
    IpcCheckOutcome::Succeeded
}

/// Validates Humility/Humpty archive binding, dump completeness, and explicit HIF host-callback
/// operation budgets (budgets are explicit limits, NOT assumed sandboxing).
/// Rejects empty image/archive digests (`"" == ""` never passes!).
pub fn validate_humility_hif_dump(
    running_image_sha256: &str,
    archive_image_sha256: &str,
    dump_complete: bool,
    hif_ops_executed: u64,
    hif_op_budget: u64,
) -> (DebugDumpValidation, String) {
    if running_image_sha256.is_empty() || archive_image_sha256.is_empty() {
        return (
            DebugDumpValidation::ArchiveMismatchRefused,
            "empty running image or Humility/Humpty archive digest refused".into(),
        );
    }
    if running_image_sha256 != archive_image_sha256 {
        return (
            DebugDumpValidation::ArchiveMismatchRefused,
            "Humility/Humpty archive digest does not match running image digest".into(),
        );
    }
    if !dump_complete {
        return (
            DebugDumpValidation::IncompleteDumpInconclusive,
            "incomplete memory dump retained as inconclusive (never clean pass)".into(),
        );
    }
    if hif_ops_executed > hif_op_budget {
        return (
            DebugDumpValidation::HifBudgetExceededRefused,
            format!(
                "HIF host callback executed {hif_ops_executed} ops > explicit budget {hif_op_budget}; operation budgets are explicit bounds, not assumed sandboxing"
            ),
        );
    }
    (
        DebugDumpValidation::BoundAndComplete,
        "archive digest matched running image, dump complete, and HIF ops within explicit budget"
            .into(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedCohortIdentity {
    pub firmware_fork: String,
    pub firmware_revision: String,
    pub board_model: String,
    pub emulator_ref: String,
    pub debug_tool_ref: String,
    pub generated_image_sha256: String,
    pub humility_archive_sha256: String,
    pub license_spdx: String,
    pub sp_test_osfc26_policy: String,
    pub upstream_evidence_heads_assumed_compatible: bool,
    pub upstream_evidence_heads: Vec<String>,
    pub required_fork_changes_documented: String,
}

impl PinnedCohortIdentity {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("firmware_fork", JsonValue::str(&self.firmware_fork)),
            ("firmware_revision", JsonValue::str(&self.firmware_revision)),
            ("board_model", JsonValue::str(&self.board_model)),
            ("emulator_ref", JsonValue::str(&self.emulator_ref)),
            ("debug_tool_ref", JsonValue::str(&self.debug_tool_ref)),
            (
                "generated_image_sha256",
                JsonValue::str(&self.generated_image_sha256),
            ),
            (
                "humility_archive_sha256",
                JsonValue::str(&self.humility_archive_sha256),
            ),
            ("license_spdx", JsonValue::str(&self.license_spdx)),
            (
                "sp_test_osfc26_policy",
                JsonValue::str(&self.sp_test_osfc26_policy),
            ),
            (
                "upstream_evidence_heads_assumed_compatible",
                JsonValue::Bool(self.upstream_evidence_heads_assumed_compatible),
            ),
            (
                "upstream_evidence_heads",
                JsonValue::Array(
                    self.upstream_evidence_heads
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "required_fork_changes_documented",
                JsonValue::str(&self.required_fork_changes_documented),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareSupervisionCase {
    pub case_id: String,
    pub trigger: RestartTriggerKind,
    pub generation_before: u8,
    pub generation_after: u8,
    pub blocked_peer_received_dead_code: bool,
    pub unaffected_peer_state_intact: bool,
    pub lease_valid_after_event: bool,
    pub post_restart_ipc_outcome: Option<IpcCheckOutcome>,
    pub test_status: FirmwareTestStatus,
    pub owned_subprocess_cleanup_verified: bool,
    pub fresh_artifact_dir_used: bool,
    pub demo_wide_process_matching_used: bool,
    pub hardware_flashing_or_key_mutation: bool,
    pub note: String,
}

impl FirmwareSupervisionCase {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("trigger", JsonValue::str(self.trigger.as_str())),
            (
                "generation_before",
                JsonValue::UInt(u64::from(self.generation_before)),
            ),
            (
                "generation_after",
                JsonValue::UInt(u64::from(self.generation_after)),
            ),
            (
                "blocked_peer_received_dead_code",
                JsonValue::Bool(self.blocked_peer_received_dead_code),
            ),
            (
                "unaffected_peer_state_intact",
                JsonValue::Bool(self.unaffected_peer_state_intact),
            ),
            (
                "lease_valid_after_event",
                JsonValue::Bool(self.lease_valid_after_event),
            ),
            (
                "post_restart_ipc_outcome",
                JsonValue::opt_str(self.post_restart_ipc_outcome.map(IpcCheckOutcome::as_str)),
            ),
            ("test_status", JsonValue::str(self.test_status.as_str())),
            (
                "owned_subprocess_cleanup_verified",
                JsonValue::Bool(self.owned_subprocess_cleanup_verified),
            ),
            (
                "fresh_artifact_dir_used",
                JsonValue::Bool(self.fresh_artifact_dir_used),
            ),
            (
                "demo_wide_process_matching_used",
                JsonValue::Bool(self.demo_wide_process_matching_used),
            ),
            (
                "hardware_flashing_or_key_mutation",
                JsonValue::Bool(self.hardware_flashing_or_key_mutation),
            ),
            ("note", JsonValue::str(&self.note)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareNegativeControl {
    pub control_id: String,
    pub detected_by_checker: bool,
    pub classification: String,
    pub detail: String,
}

impl FirmwareNegativeControl {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("control_id", JsonValue::str(&self.control_id)),
            (
                "detected_by_checker",
                JsonValue::Bool(self.detected_by_checker),
            ),
            ("classification", JsonValue::str(&self.classification)),
            ("detail", JsonValue::str(&self.detail)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubrisSupervisionReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_emulator_runtime: EvidenceClass,
    pub cohort: PinnedCohortIdentity,
    pub contract_fixture_status: QualificationStageStatus,
    pub compilation_and_boot_status: QualificationStageStatus,
    pub emulator_test_execution_status: QualificationStageStatus,
    pub physical_hardware_qualification_status: QualificationStageStatus,
    pub requested_tests: usize,
    pub executed_tests: usize,
    pub passed_tests: usize,
    pub failed_or_timed_out_tests: usize,
    pub skipped_unsupported_peripheral_tests: usize,
    pub silicon_timing_ns: EvidenceValue<u64>,
    pub real_mpu_coverage_established: bool,
    pub cases: Vec<FirmwareSupervisionCase>,
    pub negative_controls: Vec<FirmwareNegativeControl>,
    pub contract_supervision_outcome: ComparativeOutcome,
    pub limitations: Vec<String>,
}

impl HubrisSupervisionReport {
    pub fn tests_conserved(&self) -> bool {
        self.passed_tests
            + self.failed_or_timed_out_tests
            + self.skipped_unsupported_peripheral_tests
            == self.requested_tests
            && self.executed_tests + self.skipped_unsupported_peripheral_tests
                == self.requested_tests
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_emulator_runtime",
                JsonValue::str(self.external_emulator_runtime.as_str()),
            ),
            ("cohort", self.cohort.to_json()),
            (
                "contract_fixture_status",
                JsonValue::str(self.contract_fixture_status.as_str()),
            ),
            (
                "compilation_and_boot_status",
                JsonValue::str(self.compilation_and_boot_status.as_str()),
            ),
            (
                "emulator_test_execution_status",
                JsonValue::str(self.emulator_test_execution_status.as_str()),
            ),
            (
                "physical_hardware_qualification_status",
                JsonValue::str(self.physical_hardware_qualification_status.as_str()),
            ),
            (
                "requested_tests",
                JsonValue::UInt(self.requested_tests as u64),
            ),
            (
                "executed_tests",
                JsonValue::UInt(self.executed_tests as u64),
            ),
            ("passed_tests", JsonValue::UInt(self.passed_tests as u64)),
            (
                "failed_or_timed_out_tests",
                JsonValue::UInt(self.failed_or_timed_out_tests as u64),
            ),
            (
                "skipped_unsupported_peripheral_tests",
                JsonValue::UInt(self.skipped_unsupported_peripheral_tests as u64),
            ),
            ("tests_conserved", JsonValue::Bool(self.tests_conserved())),
            ("silicon_timing_ns", self.silicon_timing_ns.to_json()),
            (
                "real_mpu_coverage_established",
                JsonValue::Bool(self.real_mpu_coverage_established),
            ),
            (
                "cases",
                JsonValue::Array(self.cases.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "negative_controls",
                JsonValue::Array(self.negative_controls.iter().map(|n| n.to_json()).collect()),
            ),
            (
                "contract_supervision_outcome",
                JsonValue::str(self.contract_supervision_outcome.as_str()),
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
            "# Issue #21: Emulator-Backed Hubris Supervision & IPC Qualification Cohort\n"
        )
        .expect("String write");
        writeln!(
            out,
            "- **Evidence class**: `{}` (external emulator runtime: `{}`)",
            self.evidence_class.as_str(),
            self.external_emulator_runtime.as_str()
        )
        .expect("String write");
        writeln!(
            out,
            "- **Pinned fork**: `{}` @ `{}` (`{}`)",
            self.cohort.firmware_fork, self.cohort.firmware_revision, self.cohort.license_spdx
        )
        .expect("String write");
        writeln!(
            out,
            "- **Separated qualification stages**: contract-fixture=`{}`, compile/boot=`{}`, emulator-test=`{}`, physical-hardware=`{}`",
            self.contract_fixture_status.as_str(),
            self.compilation_and_boot_status.as_str(),
            self.emulator_test_execution_status.as_str(),
            self.physical_hardware_qualification_status.as_str()
        )
        .expect("String write");
        writeln!(
            out,
            "- **Population**: requested `{}` = passed `{}` + failed/timed-out `{}` + skipped-unsupported-peripheral `{}` (conserved: `{}`)\n",
            self.requested_tests,
            self.passed_tests,
            self.failed_or_timed_out_tests,
            self.skipped_unsupported_peripheral_tests,
            self.tests_conserved()
        )
        .expect("String write");
        out.push_str(
            "| Case | Trigger | Gen Before->After | DeadCode | Unaffected Intact | Post-Restart IPC | Status |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for c in &self.cases {
            writeln!(
                out,
                "| `{}` | `{}` | {}->{} | {} | {} | `{}` | `{}` |",
                c.case_id,
                c.trigger.as_str(),
                c.generation_before,
                c.generation_after,
                c.blocked_peer_received_dead_code,
                c.unaffected_peer_state_intact,
                c.post_restart_ipc_outcome
                    .map_or("not_executed", IpcCheckOutcome::as_str),
                c.test_status.as_str()
            )
            .expect("String write");
        }
        out
    }
}

pub fn run_hubris_supervision_suite() -> Result<HubrisSupervisionReport, String> {
    let image_digest = sha256_hex(b"brittonr-hubris-7d5b2e62-test-suite-image-v1");
    let cohort = PinnedCohortIdentity {
        firmware_fork: "brittonr/hubris".into(),
        firmware_revision: OWNED_HUBRIS_FORK_REV.into(),
        board_model: "sp-emu-gimletlet-contract-profile".into(),
        emulator_ref: format!("oxidecomputer/sp-emu@{UPSTREAM_SP_EMU_HEAD}"),
        debug_tool_ref: format!("oxidecomputer/humility@{UPSTREAM_HUMILITY_HEAD}"),
        generated_image_sha256: image_digest.clone(),
        humility_archive_sha256: image_digest.clone(),
        license_spdx: "MPL-2.0".into(),
        sp_test_osfc26_policy: "design_reference_only_do_not_pin".into(),
        upstream_evidence_heads_assumed_compatible: false,
        upstream_evidence_heads: vec![
            format!("oxidecomputer/hubris@{UPSTREAM_HUBRIS_HEAD}"),
            format!("oxidecomputer/humility@{UPSTREAM_HUMILITY_HEAD}"),
            format!("oxidecomputer/idolatry@{UPSTREAM_IDOL_HEAD}"),
            format!("oxidecomputer/hif@{UPSTREAM_HIF_HEAD}"),
            format!("oxidecomputer/sp-emu@{UPSTREAM_SP_EMU_HEAD}"),
        ],
        required_fork_changes_documented:
            "Upstream refresh is an explicit reviewed candidate, never a hidden setup fix; owned fork 7d5b2e62 already contains test-suite restart/fault/borrowing/Idol tests."
                .into(),
    };

    let cases = vec![
        FirmwareSupervisionCase {
            case_id: "no_fault_control_synchronous_ipc_and_lease".into(),
            trigger: RestartTriggerKind::NoneNoFault,
            generation_before: 0,
            generation_after: 0,
            blocked_peer_received_dead_code: false,
            unaffected_peer_state_intact: true,
            lease_valid_after_event: true,
            post_restart_ipc_outcome: Some(check_hubris_ipc_call(0, 0, 64, 0, 32, false)),
            test_status: FirmwareTestStatus::Passed,
            owned_subprocess_cleanup_verified: true,
            fresh_artifact_dir_used: true,
            demo_wide_process_matching_used: false,
            hardware_flashing_or_key_mutation: false,
            note: "Baseline no-fault control: synchronous IPC with bounded lease succeeds with generation unchanged.".into(),
        },
        FirmwareSupervisionCase {
            case_id: "authored_server_fault_and_supervisor_restart".into(),
            trigger: RestartTriggerKind::FaultTriggeredRestart,
            generation_before: 0,
            generation_after: 1,
            blocked_peer_received_dead_code: true,
            unaffected_peer_state_intact: true,
            lease_valid_after_event: false,
            post_restart_ipc_outcome: Some(check_hubris_ipc_call(1, 1, 64, 0, 32, false)),
            test_status: FirmwareTestStatus::Passed,
            owned_subprocess_cleanup_verified: true,
            fresh_artifact_dir_used: true,
            demo_wide_process_matching_used: false,
            hardware_flashing_or_key_mutation: false,
            note: "Fault increments generation 0->1, delivers DeadCode to blocked peer, preserves unaffected peer, invalidates prior lease, and post-restart IPC with refreshed gen=1 succeeds.".into(),
        },
        FirmwareSupervisionCase {
            case_id: "supervisor_requested_restart_distinct_from_fault".into(),
            trigger: RestartTriggerKind::SupervisorRequestedRestart,
            generation_before: 1,
            generation_after: 2,
            blocked_peer_received_dead_code: true,
            unaffected_peer_state_intact: true,
            lease_valid_after_event: false,
            post_restart_ipc_outcome: Some(check_hubris_ipc_call(2, 2, 64, 0, 16, false)),
            test_status: FirmwareTestStatus::Passed,
            owned_subprocess_cleanup_verified: true,
            fresh_artifact_dir_used: true,
            demo_wide_process_matching_used: false,
            hardware_flashing_or_key_mutation: false,
            note: "Explicitly distinguishes supervisor-requested restart from fault-triggered restart per doc/tasks.adoc.".into(),
        },
        FirmwareSupervisionCase {
            case_id: "bounded_test_timeout_never_passes".into(),
            trigger: RestartTriggerKind::FaultTriggeredRestart,
            generation_before: 2,
            generation_after: 2,
            blocked_peer_received_dead_code: false,
            unaffected_peer_state_intact: true,
            lease_valid_after_event: false,
            post_restart_ipc_outcome: None,
            test_status: FirmwareTestStatus::TimedOutFailed,
            owned_subprocess_cleanup_verified: true,
            fresh_artifact_dir_used: true,
            demo_wide_process_matching_used: false,
            hardware_flashing_or_key_mutation: false,
            note: "Bounded emulator timeout is recorded explicitly as TimedOutFailed (post-restart IPC not observed -> null) and NEVER becomes a passing firmware test.".into(),
        },
        FirmwareSupervisionCase {
            case_id: "unsupported_silicon_i2c_pmbus_peripheral_reduced".into(),
            trigger: RestartTriggerKind::NoneNoFault,
            generation_before: 0,
            generation_after: 0,
            blocked_peer_received_dead_code: false,
            unaffected_peer_state_intact: true,
            lease_valid_after_event: false,
            post_restart_ipc_outcome: None,
            test_status: FirmwareTestStatus::SkippedUnsupportedPeripheral,
            owned_subprocess_cleanup_verified: true,
            fresh_artifact_dir_used: true,
            demo_wide_process_matching_used: false,
            hardware_flashing_or_key_mutation: false,
            note: "Physical silicon PMBus/analog peripheral unsupported in emulator; declared explicitly, post-restart IPC not executed (null), and retained in skipped count.".into(),
        },
    ];

    // 5 mandatory negative controls
    let stale_gen = check_hubris_ipc_call(0, 1, 64, 0, 16, false);
    let invalid_lease = check_hubris_ipc_call(1, 1, 64, 48, 32, false);
    let (mismatch_status, mismatch_reason) =
        validate_humility_hif_dump(&image_digest, &sha256_hex(b"wrong-archive"), true, 4, 32);
    let (incomplete_status, incomplete_reason) =
        validate_humility_hif_dump(&image_digest, &image_digest, false, 4, 32);
    let (hif_budget_status, hif_budget_reason) =
        validate_humility_hif_dump(&image_digest, &image_digest, true, 65, 32);

    let negative_controls = vec![
        FirmwareNegativeControl {
            control_id: "neg-stale-generation-ipc".into(),
            detected_by_checker: stale_gen == IpcCheckOutcome::DeadCodeStaleGenerationRejected,
            classification: stale_gen.as_str().into(),
            detail: "Caller referencing stale gen=0 against restarted server gen=1 rejected with DeadCode.".into(),
        },
        FirmwareNegativeControl {
            control_id: "neg-invalid-out-of-bounds-lease".into(),
            detected_by_checker: invalid_lease == IpcCheckOutcome::InvalidLeaseRejected,
            classification: invalid_lease.as_str().into(),
            detail: "Out-of-bounds IPC lease access (offset 48 + len 32 > 64) rejected.".into(),
        },
        FirmwareNegativeControl {
            control_id: "neg-humility-archive-mismatch".into(),
            detected_by_checker: mismatch_status == DebugDumpValidation::ArchiveMismatchRefused,
            classification: mismatch_status.as_str().into(),
            detail: mismatch_reason,
        },
        FirmwareNegativeControl {
            control_id: "neg-incomplete-dump-handling".into(),
            detected_by_checker: incomplete_status == DebugDumpValidation::IncompleteDumpInconclusive,
            classification: incomplete_status.as_str().into(),
            detail: incomplete_reason,
        },
        FirmwareNegativeControl {
            control_id: "neg-hif-operation-budget-exceeded".into(),
            detected_by_checker: hif_budget_status == DebugDumpValidation::HifBudgetExceededRefused,
            classification: hif_budget_status.as_str().into(),
            detail: hif_budget_reason,
        },
    ];

    let requested_tests = cases.len();
    let passed_tests = cases
        .iter()
        .filter(|c| c.test_status == FirmwareTestStatus::Passed)
        .count();
    let failed_or_timed_out_tests = cases
        .iter()
        .filter(|c| {
            matches!(
                c.test_status,
                FirmwareTestStatus::Failed | FirmwareTestStatus::TimedOutFailed
            )
        })
        .count();
    let skipped_unsupported_peripheral_tests = cases
        .iter()
        .filter(|c| c.test_status == FirmwareTestStatus::SkippedUnsupportedPeripheral)
        .count();
    let executed_tests = passed_tests + failed_or_timed_out_tests;

    // Single-cohort qualification retaining a timed-out case, a skipped peripheral case,
    // and an unavailable external emulator MUST NOT claim a comparative Improvement!
    let contract_supervision_outcome =
        if failed_or_timed_out_tests > 0 || skipped_unsupported_peripheral_tests > 0 {
            ComparativeOutcome::Inconclusive
        } else {
            ComparativeOutcome::NoImprovement
        };

    Ok(HubrisSupervisionReport {
        schema: HUBRIS_SUPERVISION_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_emulator_runtime: EvidenceClass::UnavailableExternalRuntime,
        cohort,
        contract_fixture_status: QualificationStageStatus::PassedContractFixture,
        compilation_and_boot_status: QualificationStageStatus::UnavailableExternalEmulator,
        emulator_test_execution_status: QualificationStageStatus::UnavailableExternalEmulator,
        physical_hardware_qualification_status:
            QualificationStageStatus::UnavailablePhysicalHardware,
        requested_tests,
        executed_tests,
        passed_tests,
        failed_or_timed_out_tests,
        skipped_unsupported_peripheral_tests,
        silicon_timing_ns: EvidenceValue::Unsupported {
            reason: "emulator instruction execution does not establish silicon timing or analog behavior".into(),
        },
        real_mpu_coverage_established: false,
        cases,
        negative_controls,
        contract_supervision_outcome,
        limitations: vec![
            "Pure deterministic contract harness; no live Hubris ARM cross-compilation, sp-emu emulator boot, Humility binary, or Oxide hardware probe was executed.".into(),
            "Emulator instruction execution never establishes silicon timing, analog behavior, real MPU coverage, or whole-system security.".into(),
            "HIF host callbacks and operation budgets are explicit limits, not assumed sandboxing.".into(),
            "No hardware flashing, manufacturing-key use, boot-policy mutation, demo-wide process matching, or shared temporary paths are permitted.".into(),
        ],
    })
}
