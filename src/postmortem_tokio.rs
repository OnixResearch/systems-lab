//! Issue #20: Qualify Hansei (2f7defed, MPL-2.0) postmortem Tokio diagnosis vs
//! ordinary logs/native stack inspection against known Linux hang fixtures using
//! an independent external expected-state oracle and strict binary/debug refusal checks.

use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::sha256::sha256_hex;

pub const POSTMORTEM_TOKIO_SCHEMA_V1: &str = "systems-lab.postmortem-tokio.v1";
pub const HANSEI_REF_REV: &str = "2f7defed998e3bd428261aaf0ef3d580c2360e8c";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokioRuntimeFlavor {
    CurrentThread,
    MultiThread,
}

impl TokioRuntimeFlavor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CurrentThread => "current_thread",
            Self::MultiThread => "multi_thread",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticToolArm {
    OrdinaryLogsAndNativeStacks,
    HanseiPostmortemCensusAndTrace,
}

impl DiagnosticToolArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OrdinaryLogsAndNativeStacks => "ordinary_logs_and_native_stacks",
            Self::HanseiPostmortemCensusAndTrace => "hansei_postmortem_census_and_trace",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedTaskState {
    ChannelWait,
    TimerWait,
    LockContention,
    BlockedRuntimeWorker,
    BenignParkedIdleWorker,
    MidPollPossiblyTorn,
}

impl ExpectedTaskState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChannelWait => "channel_wait",
            Self::TimerWait => "timer_wait",
            Self::LockContention => "lock_contention",
            Self::BlockedRuntimeWorker => "blocked_runtime_worker",
            Self::BenignParkedIdleWorker => "benign_parked_idle_worker",
            Self::MidPollPossiblyTorn => "mid_poll_possibly_torn",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureValidationStatus {
    ValidBoundCapture,
    RefusedBinaryDebugMismatch,
    RefusedMissingV0Symbols,
    InconclusiveTruncatedCore,
    UnsupportedRuntimeLayout,
    FailedUnavailableCapture,
}

impl CaptureValidationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ValidBoundCapture => "valid_bound_capture",
            Self::RefusedBinaryDebugMismatch => "refused_binary_debug_mismatch",
            Self::RefusedMissingV0Symbols => "refused_missing_v0_symbols",
            Self::InconclusiveTruncatedCore => "inconclusive_truncated_core",
            Self::UnsupportedRuntimeLayout => "unsupported_runtime_layout",
            Self::FailedUnavailableCapture => "failed_unavailable_capture",
        }
    }
}

/// Exact capture provenance binding executable, build-id, Cargo.lock, profile, and .tinfo/DWARF.
/// Silent substitution of rebuilt binaries or debug info (and empty provenance fields) is forbidden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreCaptureProvenance {
    pub fixture_id: String,
    pub architecture: String,
    pub runtime_flavor: TokioRuntimeFlavor,
    pub expected_executable_sha256: String,
    pub observed_executable_sha256: String,
    pub expected_build_id: String,
    pub observed_build_id: String,
    pub cargo_lock_sha256: String,
    pub profile_options: String,
    pub v0_symbol_mangling_present: bool,
    pub tinfo_or_dwarf_sha256: String,
    pub expected_tinfo_sha256: String,
    pub core_truncated: bool,
    pub tokio_layout_supported: bool,
    pub capture_available: bool,
}

impl CoreCaptureProvenance {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("fixture_id", JsonValue::str(&self.fixture_id)),
            ("architecture", JsonValue::str(&self.architecture)),
            (
                "runtime_flavor",
                JsonValue::str(self.runtime_flavor.as_str()),
            ),
            (
                "expected_executable_sha256",
                JsonValue::str(&self.expected_executable_sha256),
            ),
            (
                "observed_executable_sha256",
                JsonValue::str(&self.observed_executable_sha256),
            ),
            ("expected_build_id", JsonValue::str(&self.expected_build_id)),
            ("observed_build_id", JsonValue::str(&self.observed_build_id)),
            ("cargo_lock_sha256", JsonValue::str(&self.cargo_lock_sha256)),
            ("profile_options", JsonValue::str(&self.profile_options)),
            (
                "v0_symbol_mangling_present",
                JsonValue::Bool(self.v0_symbol_mangling_present),
            ),
            (
                "tinfo_or_dwarf_sha256",
                JsonValue::str(&self.tinfo_or_dwarf_sha256),
            ),
            (
                "expected_tinfo_sha256",
                JsonValue::str(&self.expected_tinfo_sha256),
            ),
            ("core_truncated", JsonValue::Bool(self.core_truncated)),
            (
                "tokio_layout_supported",
                JsonValue::Bool(self.tokio_layout_supported),
            ),
            ("capture_available", JsonValue::Bool(self.capture_available)),
        ])
    }
}

/// Validates capture integrity BEFORE any postmortem census/trace may be accepted.
/// Rejects empty hashes/IDs/profile strings (`"" == ""` never passes!), mismatches,
/// missing v0 symbols, truncated cores, unsupported layouts, and unavailable capture.
pub fn validate_core_capture(prov: &CoreCaptureProvenance) -> (CaptureValidationStatus, String) {
    if !prov.capture_available {
        return (
            CaptureValidationStatus::FailedUnavailableCapture,
            "capture/analysis unavailable; explicit failure (never empty success)".into(),
        );
    }
    if prov.core_truncated {
        return (
            CaptureValidationStatus::InconclusiveTruncatedCore,
            "core dump truncated; refused as inconclusive rather than zero-task success".into(),
        );
    }
    if prov.fixture_id.is_empty()
        || prov.architecture.is_empty()
        || prov.expected_executable_sha256.is_empty()
        || prov.observed_executable_sha256.is_empty()
        || prov.expected_build_id.is_empty()
        || prov.observed_build_id.is_empty()
        || prov.cargo_lock_sha256.is_empty()
        || prov.profile_options.is_empty()
        || prov.tinfo_or_dwarf_sha256.is_empty()
        || prov.expected_tinfo_sha256.is_empty()
    {
        return (
            CaptureValidationStatus::RefusedBinaryDebugMismatch,
            "empty provenance field (executable/build-id/lockfile/profile/.tinfo) refused".into(),
        );
    }
    if prov.expected_executable_sha256 != prov.observed_executable_sha256
        || prov.expected_build_id != prov.observed_build_id
        || prov.tinfo_or_dwarf_sha256 != prov.expected_tinfo_sha256
    {
        return (
            CaptureValidationStatus::RefusedBinaryDebugMismatch,
            "binary/build-id/.tinfo pair mismatch detected; silent substitution refused".into(),
        );
    }
    if !prov.v0_symbol_mangling_present {
        return (
            CaptureValidationStatus::RefusedMissingV0Symbols,
            "v0 symbol mangling absent; Hansei cannot resolve Tokio task types safely".into(),
        );
    }
    if !prov.tokio_layout_supported {
        return (
            CaptureValidationStatus::UnsupportedRuntimeLayout,
            "Tokio runtime layout version unsupported by pinned Hansei revision".into(),
        );
    }
    (
        CaptureValidationStatus::ValidBoundCapture,
        "executable, build-id, Cargo.lock, v0 symbols, .tinfo, and intact core verified".into(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureDiagnosticComparison {
    pub fixture_id: String,
    pub runtime_flavor: TokioRuntimeFlavor,
    pub oracle_expected_state: ExpectedTaskState,
    pub tool_arm: DiagnosticToolArm,
    pub expected_tasks: usize,
    pub discovered_tasks: usize,
    pub classified_matching_oracle: usize,
    pub unclassified_tasks: usize,
    pub missing_tasks: usize,
    pub possibly_torn_tasks: usize,
    pub false_deadlock_labels: usize,
    pub workload_ticks: u64,
    pub capture_cost_ticks: u64,
    pub analysis_cost_ticks: u64,
    pub retained_core_bytes: EvidenceValue<u64>,
    pub physical_analysis_ms: EvidenceValue<u64>,
    pub validation_status: CaptureValidationStatus,
}

impl FixtureDiagnosticComparison {
    /// Strict two-level task population conservation:
    /// 1. `classified_matching_oracle + unclassified_tasks + possibly_torn_tasks == discovered_tasks`
    /// 2. `discovered_tasks + missing_tasks == expected_tasks`
    pub fn tasks_accounted(&self) -> bool {
        self.classified_matching_oracle + self.unclassified_tasks + self.possibly_torn_tasks
            == self.discovered_tasks
            && self.discovered_tasks + self.missing_tasks == self.expected_tasks
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("fixture_id", JsonValue::str(&self.fixture_id)),
            (
                "runtime_flavor",
                JsonValue::str(self.runtime_flavor.as_str()),
            ),
            (
                "oracle_expected_state",
                JsonValue::str(self.oracle_expected_state.as_str()),
            ),
            ("tool_arm", JsonValue::str(self.tool_arm.as_str())),
            (
                "expected_tasks",
                JsonValue::UInt(self.expected_tasks as u64),
            ),
            (
                "discovered_tasks",
                JsonValue::UInt(self.discovered_tasks as u64),
            ),
            (
                "classified_matching_oracle",
                JsonValue::UInt(self.classified_matching_oracle as u64),
            ),
            (
                "unclassified_tasks",
                JsonValue::UInt(self.unclassified_tasks as u64),
            ),
            ("missing_tasks", JsonValue::UInt(self.missing_tasks as u64)),
            (
                "possibly_torn_tasks",
                JsonValue::UInt(self.possibly_torn_tasks as u64),
            ),
            (
                "false_deadlock_labels",
                JsonValue::UInt(self.false_deadlock_labels as u64),
            ),
            ("tasks_accounted", JsonValue::Bool(self.tasks_accounted())),
            ("workload_ticks", JsonValue::UInt(self.workload_ticks)),
            (
                "capture_cost_ticks",
                JsonValue::UInt(self.capture_cost_ticks),
            ),
            (
                "analysis_cost_ticks",
                JsonValue::UInt(self.analysis_cost_ticks),
            ),
            ("retained_core_bytes", self.retained_core_bytes.to_json()),
            ("physical_analysis_ms", self.physical_analysis_ms.to_json()),
            (
                "validation_status",
                JsonValue::str(self.validation_status.as_str()),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalNegativeControl {
    pub control_id: String,
    pub status: CaptureValidationStatus,
    pub refused_empty_success: bool,
    pub reason: String,
}

impl RefusalNegativeControl {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("control_id", JsonValue::str(&self.control_id)),
            ("status", JsonValue::str(self.status.as_str())),
            (
                "refused_empty_success",
                JsonValue::Bool(self.refused_empty_success),
            ),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostmortemTokioReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_hansei_linux_core_runtime: EvidenceClass,
    pub pinned_hansei_revision: String,
    pub hansei_license: String,
    pub seed_toolchain_preserved: bool,
    pub capture_provenance: CoreCaptureProvenance,
    pub fixture_comparisons: Vec<FixtureDiagnosticComparison>,
    pub negative_controls: Vec<RefusalNegativeControl>,
    pub diagnostic_accuracy_contract_outcome: ComparativeOutcome,
    pub throughput_benefit_presumed: bool,
    pub limitations: Vec<String>,
}

impl PostmortemTokioReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_hansei_linux_core_runtime",
                JsonValue::str(self.external_hansei_linux_core_runtime.as_str()),
            ),
            (
                "pinned_hansei_revision",
                JsonValue::str(&self.pinned_hansei_revision),
            ),
            ("hansei_license", JsonValue::str(&self.hansei_license)),
            (
                "seed_toolchain_preserved",
                JsonValue::Bool(self.seed_toolchain_preserved),
            ),
            ("capture_provenance", self.capture_provenance.to_json()),
            (
                "fixture_comparisons",
                JsonValue::Array(
                    self.fixture_comparisons
                        .iter()
                        .map(|f| f.to_json())
                        .collect(),
                ),
            ),
            (
                "negative_controls",
                JsonValue::Array(self.negative_controls.iter().map(|n| n.to_json()).collect()),
            ),
            (
                "diagnostic_accuracy_contract_outcome",
                JsonValue::str(self.diagnostic_accuracy_contract_outcome.as_str()),
            ),
            (
                "throughput_benefit_presumed",
                JsonValue::Bool(self.throughput_benefit_presumed),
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
            "# Issue #20: Hansei Postmortem Tokio Diagnosis vs Logs & Native Stacks\n"
        )
        .expect("String write");
        writeln!(
            out,
            "- **Evidence class**: `{}` (external Hansei Linux core runtime: `{}`)",
            self.evidence_class.as_str(),
            self.external_hansei_linux_core_runtime.as_str()
        )
        .expect("String write");
        writeln!(
            out,
            "- **Pinned Hansei**: `{}` (`{}`); seed toolchain preserved: `{}`; derived diagnostic outcome: `{}`\n",
            self.pinned_hansei_revision,
            self.hansei_license,
            self.seed_toolchain_preserved,
            self.diagnostic_accuracy_contract_outcome.as_str()
        )
        .expect("String write");
        out.push_str(
            "| Fixture | Runtime | Tool Arm | Discovered/Expected | Matched | Unclassified | Missing | Torn | False Deadlocks |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for f in &self.fixture_comparisons {
            writeln!(
                out,
                "| `{}` | `{}` | `{}` | {}/{} | {} | {} | {} | {} | {} |",
                f.fixture_id,
                f.runtime_flavor.as_str(),
                f.tool_arm.as_str(),
                f.discovered_tasks,
                f.expected_tasks,
                f.classified_matching_oracle,
                f.unclassified_tasks,
                f.missing_tasks,
                f.possibly_torn_tasks,
                f.false_deadlock_labels
            )
            .expect("String write");
        }
        out
    }
}

pub fn run_postmortem_tokio_suite() -> Result<PostmortemTokioReport, String> {
    let base_prov = CoreCaptureProvenance {
        fixture_id: "disposable-tokio-hang-corpus-v1".into(),
        architecture: "x86_64-unknown-linux-gnu".into(),
        runtime_flavor: TokioRuntimeFlavor::MultiThread,
        expected_executable_sha256: sha256_hex(b"tokio-hang-fixture-bin-v1"),
        observed_executable_sha256: sha256_hex(b"tokio-hang-fixture-bin-v1"),
        expected_build_id: "build-id-tokio-hang-v1".into(),
        observed_build_id: "build-id-tokio-hang-v1".into(),
        cargo_lock_sha256: sha256_hex(b"tokio-hang-cargo-lock-v1"),
        profile_options: "release-with-debuginfo,symbol-mangling=v0".into(),
        v0_symbol_mangling_present: true,
        tinfo_or_dwarf_sha256: sha256_hex(b"tokio-hang-tinfo-v1"),
        expected_tinfo_sha256: sha256_hex(b"tokio-hang-tinfo-v1"),
        core_truncated: false,
        tokio_layout_supported: true,
        capture_available: true,
    };

    let (base_status, _) = validate_core_capture(&base_prov);
    if base_status != CaptureValidationStatus::ValidBoundCapture {
        return Err("baseline capture provenance failed validation".into());
    }

    let specs = [
        (
            "channel_wait_multithread",
            TokioRuntimeFlavor::MultiThread,
            ExpectedTaskState::ChannelWait,
            4usize,
            (2usize, 1usize, 1usize, 2usize, 0usize, 0usize),
            (4usize, 4usize, 0usize, 0usize, 0usize, 0usize),
        ),
        (
            "timer_wait_current_thread",
            TokioRuntimeFlavor::CurrentThread,
            ExpectedTaskState::TimerWait,
            3,
            (1, 1, 0, 2, 0, 0),
            (3, 3, 0, 0, 0, 0),
        ),
        (
            "lock_contention_multithread",
            TokioRuntimeFlavor::MultiThread,
            ExpectedTaskState::LockContention,
            4,
            (2, 1, 1, 2, 0, 0),
            (4, 4, 0, 0, 0, 0),
        ),
        (
            "deliberately_blocked_runtime_worker",
            TokioRuntimeFlavor::MultiThread,
            ExpectedTaskState::BlockedRuntimeWorker,
            4,
            (4, 2, 2, 0, 0, 0),
            (4, 4, 0, 0, 0, 0),
        ),
        (
            "benign_parked_idle_worker_control",
            TokioRuntimeFlavor::MultiThread,
            ExpectedTaskState::BenignParkedIdleWorker,
            2,
            (2, 1, 1, 0, 0, 1),
            (2, 2, 0, 0, 0, 0),
        ),
        (
            "mid_poll_torn_task_state_case",
            TokioRuntimeFlavor::MultiThread,
            ExpectedTaskState::MidPollPossiblyTorn,
            3,
            (2, 1, 1, 1, 0, 0),
            (3, 2, 0, 0, 1, 0),
        ),
    ];

    let mut fixture_comparisons = Vec::new();
    for (fid, flavor, oracle_state, expected, logs_tuple, hansei_tuple) in specs {
        for (arm, tup, cap_ticks, anal_ticks) in [
            (
                DiagnosticToolArm::OrdinaryLogsAndNativeStacks,
                logs_tuple,
                2u64,
                3u64,
            ),
            (
                DiagnosticToolArm::HanseiPostmortemCensusAndTrace,
                hansei_tuple,
                5u64,
                7u64,
            ),
        ] {
            let cmp = FixtureDiagnosticComparison {
                fixture_id: fid.into(),
                runtime_flavor: flavor,
                oracle_expected_state: oracle_state,
                tool_arm: arm,
                expected_tasks: expected,
                discovered_tasks: tup.0,
                classified_matching_oracle: tup.1,
                unclassified_tasks: tup.2,
                missing_tasks: tup.3,
                possibly_torn_tasks: tup.4,
                false_deadlock_labels: tup.5,
                workload_ticks: 15,
                capture_cost_ticks: cap_ticks,
                analysis_cost_ticks: anal_ticks,
                retained_core_bytes: EvidenceValue::Unknown {
                    reason: "contract harness; no live Linux ELF core dump generated".into(),
                },
                physical_analysis_ms: EvidenceValue::Unsupported {
                    reason: "logical ticks do not measure live Hansei DWARF/.tinfo analysis ms"
                        .into(),
                },
                validation_status: CaptureValidationStatus::ValidBoundCapture,
            };
            if !cmp.tasks_accounted() {
                return Err(format!(
                    "fixture {} arm {} failed task population conservation",
                    fid,
                    arm.as_str()
                ));
            }
            fixture_comparisons.push(cmp);
        }
    }

    // Derive diagnostic_accuracy_contract_outcome from comparing Hansei vs ordinary logs/stacks
    let logs_matched: usize = fixture_comparisons
        .iter()
        .filter(|f| f.tool_arm == DiagnosticToolArm::OrdinaryLogsAndNativeStacks)
        .map(|f| f.classified_matching_oracle)
        .sum();
    let hansei_matched: usize = fixture_comparisons
        .iter()
        .filter(|f| f.tool_arm == DiagnosticToolArm::HanseiPostmortemCensusAndTrace)
        .map(|f| f.classified_matching_oracle)
        .sum();
    let logs_false_dl: usize = fixture_comparisons
        .iter()
        .filter(|f| f.tool_arm == DiagnosticToolArm::OrdinaryLogsAndNativeStacks)
        .map(|f| f.false_deadlock_labels)
        .sum();
    let hansei_false_dl: usize = fixture_comparisons
        .iter()
        .filter(|f| f.tool_arm == DiagnosticToolArm::HanseiPostmortemCensusAndTrace)
        .map(|f| f.false_deadlock_labels)
        .sum();
    let diagnostic_accuracy_contract_outcome =
        if hansei_matched > logs_matched && hansei_false_dl <= logs_false_dl {
            ComparativeOutcome::Improvement
        } else if hansei_matched < logs_matched || hansei_false_dl > logs_false_dl {
            ComparativeOutcome::Regression
        } else {
            ComparativeOutcome::NoImprovement
        };

    // 5 mandatory refusal negative controls
    let mut wrong_bin = base_prov.clone();
    wrong_bin.observed_executable_sha256 = sha256_hex(b"rebuilt-mismatched-bin");

    let mut missing_v0 = base_prov.clone();
    missing_v0.v0_symbol_mangling_present = false;

    let mut truncated = base_prov.clone();
    truncated.core_truncated = true;

    let mut unsupported_layout = base_prov.clone();
    unsupported_layout.tokio_layout_supported = false;

    let mut unavailable = base_prov.clone();
    unavailable.capture_available = false;

    let neg_inputs = [
        ("neg-wrong-binary-debug-pair", wrong_bin),
        ("neg-missing-v0-symbols", missing_v0),
        ("neg-truncated-core-dump", truncated),
        ("neg-unsupported-tokio-layout", unsupported_layout),
        ("neg-unavailable-capture-or-analysis", unavailable),
    ];

    let mut negative_controls = Vec::new();
    for (id, prov) in neg_inputs {
        let (status, reason) = validate_core_capture(&prov);
        if status == CaptureValidationStatus::ValidBoundCapture {
            return Err(format!("negative control {id} unexpectedly validated"));
        }
        negative_controls.push(RefusalNegativeControl {
            control_id: id.into(),
            status,
            refused_empty_success: true,
            reason,
        });
    }

    Ok(PostmortemTokioReport {
        schema: POSTMORTEM_TOKIO_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_hansei_linux_core_runtime: EvidenceClass::UnavailableExternalRuntime,
        pinned_hansei_revision: HANSEI_REF_REV.into(),
        hansei_license: "MPL-2.0".into(),
        seed_toolchain_preserved: true,
        capture_provenance: base_prov,
        fixture_comparisons,
        negative_controls,
        diagnostic_accuracy_contract_outcome,
        throughput_benefit_presumed: false,
        limitations: vec![
            "Pure deterministic contract harness; no real Tokio async runtime was executed and no live Linux ELF core dump or Hansei binary ran in this workspace.".into(),
            "Core snapshots never establish event completeness, deterministic replay, or security isolation; mid-poll task state may be torn per Hansei trace.rs.".into(),
            "No throughput benefit is presumed; capture cost, retained bytes, and analysis time stay strictly separate from workload time.".into(),
            "Task/attempt identity and cancellation/reconciliation authority stay with Kiln, Lattice, and Molten.".into(),
        ],
    })
}
