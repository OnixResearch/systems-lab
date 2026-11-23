//! Issue #25: Default-off protocol and capability-gate validator comparing Hoy
//! (`Hypervisor.framework`, using `Virtualization.framework` only to install restore
//! images) against Apple's `Virtualization.framework` on boot-to-ssh, snapshot save
//! pause, snapshot restore, and optional default-off guest-GPU (`llama.cpp`) parity.
//!
//! When no named Apple silicon host and licensed macOS guest image are available,
//! this stays a protocol document (`ProtocolDocumentOnlyUnavailableHost`), never
//! fabricating live VM timings or silently falling back to CPU on GPU probes.

use std::fmt::Write as FmtWrite;

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::sha256::sha256_hex;

pub const MACOS_VMM_PARITY_SCHEMA_V1: &str = "systems-lab.macos-vmm-parity.v1";

/// Unverified authors' launch claims (12 Nov 2026 M4 Pro median of 5 runs; M2 Mac GPU)
/// recorded strictly as external provenance — NEVER imported as pass/fail targets.
pub const AUTHOR_CLAIMED_TIMINGS_MS: &[u64] = &[5_300, 6_600, 770, 2_800, 1_200, 3_000];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmArm {
    AppleVirtualizationFramework,
    HoyHypervisorFramework,
}

impl VmmArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppleVirtualizationFramework => "apple_virtualization_framework",
            Self::HoyHypervisorFramework => "hoy_hypervisor_framework",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAndImagePrerequisites {
    pub host_name: Option<String>,
    pub host_arch: String,
    pub host_os: String,
    pub host_macos_version: Option<String>,
    pub guest_macos_version: Option<String>,
    pub licensed_guest_image_sha256: Option<String>,
    pub same_guest_image_for_both_arms: bool,
    pub execution_opt_in_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionGateOutcome {
    ProtocolDocumentOnlyUnavailableHost { reasons: Vec<String> },
    DefaultOffNotEnabled { reason: String },
    EligibleForLocalExecution,
}

impl ExecutionGateOutcome {
    pub fn as_status(&self) -> &'static str {
        match self {
            Self::ProtocolDocumentOnlyUnavailableHost { .. } => {
                "protocol_document_only_unavailable_host"
            }
            Self::DefaultOffNotEnabled { .. } => "default_off_not_enabled",
            Self::EligibleForLocalExecution => "eligible_for_local_execution",
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::ProtocolDocumentOnlyUnavailableHost { reasons } => JsonValue::object([
                ("status", JsonValue::str(self.as_status())),
                (
                    "reasons",
                    JsonValue::Array(reasons.iter().map(JsonValue::str).collect()),
                ),
            ]),
            Self::DefaultOffNotEnabled { reason } => JsonValue::object([
                ("status", JsonValue::str(self.as_status())),
                ("reason", JsonValue::str(reason)),
            ]),
            Self::EligibleForLocalExecution => {
                JsonValue::object([("status", JsonValue::str(self.as_status()))])
            }
        }
    }
}

/// Evaluates whether the workspace/host satisfies the named Apple silicon host +
/// licensed macOS guest image prerequisites.
pub fn evaluate_host_prerequisites(p: &HostAndImagePrerequisites) -> ExecutionGateOutcome {
    let mut missing = Vec::new();
    if p.host_name.as_deref().unwrap_or("").is_empty() {
        missing.push("no named Apple silicon host attached".into());
    }
    if p.host_os != "macos" || p.host_arch != "aarch64" {
        missing.push(format!(
            "host platform {}/{} is not Apple silicon macOS (aarch64/macos)",
            p.host_arch, p.host_os
        ));
    }
    if p.host_macos_version.as_deref().unwrap_or("").is_empty()
        || p.guest_macos_version.as_deref().unwrap_or("").is_empty()
    {
        missing.push("host or guest macOS version is unrecorded".into());
    }
    if p.licensed_guest_image_sha256
        .as_deref()
        .unwrap_or("")
        .is_empty()
    {
        missing.push("no licensed macOS guest image digest available".into());
    }
    if !p.same_guest_image_for_both_arms {
        missing.push("both arms must share the exact same frozen macOS guest image".into());
    }
    if !missing.is_empty() {
        return ExecutionGateOutcome::ProtocolDocumentOnlyUnavailableHost { reasons: missing };
    }
    if !p.execution_opt_in_enabled {
        return ExecutionGateOutcome::DefaultOffNotEnabled {
            reason: "execution is default-off unless explicitly opted in on the named host".into(),
        };
    }
    ExecutionGateOutcome::EligibleForLocalExecution
}

/// Guard ensuring protocol configurations NEVER import the authors' launch figures
/// (`5.3s / 6.6s / 0.77s / 2.8s / 1.2s / 3.0s`) as acceptance targets.
pub fn validate_no_author_claim_targets(configured_target_ms: Option<u64>) -> Result<(), String> {
    if let Some(target) = configured_target_ms {
        if AUTHOR_CLAIMED_TIMINGS_MS.contains(&target) {
            return Err(format!(
                "refused: target {target} ms imports unverified Hoy launch claim as an acceptance threshold"
            ));
        }
        return Err(
            "refused: measure-first VMM parity protocol forbids importing external timing claims as pass/fail targets".into(),
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestGpuProbeOutcome {
    DisabledDefaultOff,
    PassedMetalGpuProbe,
    SkippedUnsupportedGpu,
    RejectedSilentCpuFallback,
    RejectedPinnedAssetMismatch,
}

impl GuestGpuProbeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DisabledDefaultOff => "disabled_default_off",
            Self::PassedMetalGpuProbe => "passed_metal_gpu_probe",
            Self::SkippedUnsupportedGpu => "skipped_unsupported_gpu",
            Self::RejectedSilentCpuFallback => "rejected_silent_cpu_fallback",
            Self::RejectedPinnedAssetMismatch => "rejected_pinned_asset_mismatch",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestGpuProbeRequest {
    pub arm: VmmArm,
    pub gpu_arm_enabled: bool,
    pub host_llama_cpp_rev: String,
    pub guest_llama_cpp_rev: String,
    pub host_model_sha256: String,
    pub guest_model_sha256: String,
    pub metal_gpu_capable: bool,
    pub experimental_gpu_unstable: bool,
    pub attempted_silent_cpu_fallback: bool,
}

/// Validates the optional default-off guest-GPU arm. An unavailable or experimental
/// GPU path MUST be recorded as `SkippedUnsupportedGpu`, NEVER a silent CPU fallback.
pub fn evaluate_guest_gpu_probe(req: &GuestGpuProbeRequest) -> (GuestGpuProbeOutcome, String) {
    if !req.gpu_arm_enabled {
        return (
            GuestGpuProbeOutcome::DisabledDefaultOff,
            "optional guest-GPU arm is default-off".into(),
        );
    }
    if req.host_llama_cpp_rev.is_empty()
        || req.host_llama_cpp_rev != req.guest_llama_cpp_rev
        || req.host_model_sha256.is_empty()
        || req.host_model_sha256 != req.guest_model_sha256
    {
        return (
            GuestGpuProbeOutcome::RejectedPinnedAssetMismatch,
            "host and guest must pin identical non-empty llama.cpp revision and model SHA-256"
                .into(),
        );
    }
    if req.attempted_silent_cpu_fallback {
        return (
            GuestGpuProbeOutcome::RejectedSilentCpuFallback,
            "silent CPU fallback when Metal/GPU probe fails is forbidden; must record SkippedUnsupportedGpu".into(),
        );
    }
    if !req.metal_gpu_capable || req.experimental_gpu_unstable {
        return (
            GuestGpuProbeOutcome::SkippedUnsupportedGpu,
            "unavailable or experimental guest GPU path recorded as skip, never silent CPU fallback".into(),
        );
    }
    (
        GuestGpuProbeOutcome::PassedMetalGpuProbe,
        "Metal/GPU capability probe passed with matching pinned llama.cpp build and model".into(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialRunOutcome {
    CompletedValid,
    FailedInstall,
    FailedStart,
    FailedSshTimeout,
    FailedSnapshotSave,
    FailedSnapshotRestore,
}

impl TrialRunOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompletedValid => "completed_valid",
            Self::FailedInstall => "failed_install",
            Self::FailedStart => "failed_start",
            Self::FailedSshTimeout => "failed_ssh_timeout",
            Self::FailedSnapshotSave => "failed_snapshot_save",
            Self::FailedSnapshotRestore => "failed_snapshot_restore",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmmDryRunSample {
    pub run_index: u32,
    pub arm: VmmArm,
    pub outcome: TrialRunOutcome,
    /// Synthetic logical ticks used solely to exercise the complete-failure-retaining
    /// reducer — strictly labeled contract dry-run, never physical milliseconds.
    pub synthetic_boot_ticks: Option<u64>,
    pub synthetic_pause_ticks: Option<u64>,
    pub synthetic_restore_ticks: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DryRunArmSummary {
    pub arm: VmmArm,
    pub planned_runs: usize,
    pub completed_valid: usize,
    pub failed_install: usize,
    pub failed_start: usize,
    pub failed_other: usize,
    pub median_boot_ticks: Option<u64>,
    pub median_pause_ticks: Option<u64>,
    pub median_restore_ticks: Option<u64>,
}

impl DryRunArmSummary {
    pub fn population_conserved(&self) -> bool {
        self.planned_runs
            == self.completed_valid + self.failed_install + self.failed_start + self.failed_other
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            ("planned_runs", JsonValue::UInt(self.planned_runs as u64)),
            (
                "completed_valid",
                JsonValue::UInt(self.completed_valid as u64),
            ),
            (
                "failed_install",
                JsonValue::UInt(self.failed_install as u64),
            ),
            ("failed_start", JsonValue::UInt(self.failed_start as u64)),
            ("failed_other", JsonValue::UInt(self.failed_other as u64)),
            (
                "population_conserved",
                JsonValue::Bool(self.population_conserved()),
            ),
            (
                "median_synthetic_boot_ticks",
                JsonValue::opt_u64(self.median_boot_ticks),
            ),
            (
                "median_synthetic_pause_ticks",
                JsonValue::opt_u64(self.median_pause_ticks),
            ),
            (
                "median_synthetic_restore_ticks",
                JsonValue::opt_u64(self.median_restore_ticks),
            ),
        ])
    }
}

fn median(mut vals: Vec<u64>) -> Option<u64> {
    if vals.is_empty() {
        return None;
    }
    vals.sort_unstable();
    Some(vals[vals.len() / 2])
}

/// Reduces a slice of VMM trial samples while strictly retaining every install,
/// start, ssh, and snapshot failure in the population denominator.
pub fn summarize_vmm_samples(arm: VmmArm, samples: &[VmmDryRunSample]) -> DryRunArmSummary {
    let mut planned = 0;
    let mut completed = 0;
    let mut failed_install = 0;
    let mut failed_start = 0;
    let mut failed_other = 0;
    let mut boots = Vec::new();
    let mut pauses = Vec::new();
    let mut restores = Vec::new();

    for s in samples.iter().filter(|s| s.arm == arm) {
        planned += 1;
        match s.outcome {
            TrialRunOutcome::CompletedValid => {
                completed += 1;
                if let Some(b) = s.synthetic_boot_ticks {
                    boots.push(b);
                }
                if let Some(p) = s.synthetic_pause_ticks {
                    pauses.push(p);
                }
                if let Some(r) = s.synthetic_restore_ticks {
                    restores.push(r);
                }
            }
            TrialRunOutcome::FailedInstall => failed_install += 1,
            TrialRunOutcome::FailedStart => failed_start += 1,
            TrialRunOutcome::FailedSshTimeout
            | TrialRunOutcome::FailedSnapshotSave
            | TrialRunOutcome::FailedSnapshotRestore => failed_other += 1,
        }
    }

    DryRunArmSummary {
        arm,
        planned_runs: planned,
        completed_valid: completed,
        failed_install,
        failed_start,
        failed_other,
        median_boot_ticks: median(boots),
        median_pause_ticks: median(pauses),
        median_restore_ticks: median(restores),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacosVmmParitySuiteReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_runtime_status: EvidenceClass,
    pub workspace_gate: ExecutionGateOutcome,
    pub execution_default_off: bool,
    pub guest_gpu_default_off: bool,
    pub vmm_or_guest_image_bundled_in_repo: bool,
    pub author_claim_target_guard_rejected_5300ms: bool,
    pub gpu_probe_controls: Vec<(String, GuestGpuProbeOutcome, String)>,
    pub live_boot_to_ssh_ms: EvidenceValue<u64>,
    pub live_snapshot_pause_ms: EvidenceValue<u64>,
    pub live_snapshot_restore_ms: EvidenceValue<u64>,
    pub live_gpu_prompt_tok_per_s: EvidenceValue<u64>,
    pub live_gpu_gen_tok_per_s: EvidenceValue<u64>,
    pub contract_dry_run_summaries: Vec<DryRunArmSummary>,
}

impl MacosVmmParitySuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            ("evidence_class", JsonValue::str(self.evidence_class.as_str())),
            (
                "external_runtime_status",
                JsonValue::str(self.external_runtime_status.as_str()),
            ),
            ("workspace_gate", self.workspace_gate.to_json()),
            (
                "execution_default_off",
                JsonValue::Bool(self.execution_default_off),
            ),
            (
                "guest_gpu_default_off",
                JsonValue::Bool(self.guest_gpu_default_off),
            ),
            (
                "vmm_or_guest_image_bundled_in_repo",
                JsonValue::Bool(self.vmm_or_guest_image_bundled_in_repo),
            ),
            (
                "protocol_definitions",
                JsonValue::object([
                    (
                        "boot_to_ssh",
                        JsonValue::str(
                            "elapsed time from VMM start request until guest ssh answers authenticated probe",
                        ),
                    ),
                    (
                        "snapshot_save_pause",
                        JsonValue::str("guest pause interval while saving a snapshot"),
                    ),
                    (
                        "snapshot_restore",
                        JsonValue::str(
                            "elapsed time from restore request until the guest is running and responsive again",
                        ),
                    ),
                    ("sample_count_planned_per_arm", JsonValue::UInt(5)),
                    (
                        "same_guest_image_required",
                        JsonValue::Bool(true),
                    ),
                ]),
            ),
            (
                "unverified_external_claims_not_targets",
                JsonValue::object([
                    ("hoy_launch_url", JsonValue::str("https://hoy.cua.ai/launch")),
                    ("hoy_docs_url", JsonValue::str("https://hoy.cua.ai/")),
                    (
                        "public_cua_repo_note",
                        JsonValue::str(
                            "trycua/cua contains Lume (Virtualization.framework), not Hoy VMM source",
                        ),
                    ),
                    (
                        "author_claim_target_guard_rejected_5300ms",
                        JsonValue::Bool(self.author_claim_target_guard_rejected_5300ms),
                    ),
                ]),
            ),
            (
                "non_goals",
                JsonValue::Array(vec![
                    JsonValue::str("does_not_replace_chaoscontrol_issue_5"),
                    JsonValue::str("does_not_replace_hubris_emulator_issue_21"),
                    JsonValue::str("no_vmm_security_escape_testing"),
                    JsonValue::str("no_cloud_or_linux_guest_generalization"),
                    JsonValue::str("not_a_production_admission_path_for_kiln_or_lattice"),
                ]),
            ),
            (
                "gpu_probe_controls",
                JsonValue::Array(
                    self.gpu_probe_controls
                        .iter()
                        .map(|(name, outcome, reason)| {
                            JsonValue::object([
                                ("control", JsonValue::str(name)),
                                ("outcome", JsonValue::str(outcome.as_str())),
                                ("reason", JsonValue::str(reason)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "live_measurements",
                JsonValue::object([
                    ("boot_to_ssh_ms", self.live_boot_to_ssh_ms.to_json()),
                    (
                        "snapshot_save_pause_ms",
                        self.live_snapshot_pause_ms.to_json(),
                    ),
                    (
                        "snapshot_restore_ms",
                        self.live_snapshot_restore_ms.to_json(),
                    ),
                    (
                        "gpu_prompt_tok_per_s",
                        self.live_gpu_prompt_tok_per_s.to_json(),
                    ),
                    ("gpu_gen_tok_per_s", self.live_gpu_gen_tok_per_s.to_json()),
                ]),
            ),
            (
                "contract_dry_run_reducer_check",
                JsonValue::Array(
                    self.contract_dry_run_summaries
                        .iter()
                        .map(DryRunArmSummary::to_json)
                        .collect(),
                ),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        writeln!(
            md,
            "# Issue #25: Hoy vs Apple Virtualization.framework Parity Protocol\n\n\
             - **Evidence class**: `{}` (live macOS VMM runtime: `{}`)\n\
             - **Workspace gate status**: `{}` (stays protocol document without a named Apple silicon host + licensed macOS guest image)\n\
             - **Execution default-off**: `{}`; **Guest-GPU arm default-off**: `{}`; **VMM/image bundled**: `{}`\n\
             - **Author-claim non-target guard**: rejected `5300 ms` threshold (`{}`)\n\n\
             ## Optional Guest-GPU Capability Probe Controls\n\n\
             | Control | Outcome | Reason |\n\
             | --- | --- | --- |",
            self.evidence_class.as_str(),
            self.external_runtime_status.as_str(),
            self.workspace_gate.as_status(),
            self.execution_default_off,
            self.guest_gpu_default_off,
            self.vmm_or_guest_image_bundled_in_repo,
            self.author_claim_target_guard_rejected_5300ms,
        )
        .expect("md write");
        for (name, outcome, reason) in &self.gpu_probe_controls {
            writeln!(md, "| `{name}` | `{}` | {reason} |", outcome.as_str()).expect("md write");
        }
        writeln!(
            md,
            "\n## Contract Dry-Run Failure-Retaining Reducer Check (Synthetic Ticks, NOT Live macOS Timings)\n\n\
             | VMM Arm | Planned | Completed Valid | Install Failures | Start Failures | Other Failures | Population Conserved |\n\
             | --- | --- | --- | --- | --- | --- | --- |"
        )
        .expect("md write");
        for s in &self.contract_dry_run_summaries {
            writeln!(
                md,
                "| `{}` | {} | {} | {} | {} | {} | {} |",
                s.arm.as_str(),
                s.planned_runs,
                s.completed_valid,
                s.failed_install,
                s.failed_start,
                s.failed_other,
                s.population_conserved(),
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Limitations & Non-Goals\n\n\
             - Live `boot_to_ssh_ms`, `snapshot_save_pause_ms`, `snapshot_restore_ms`, and `llama.cpp` GPU tok/s are all `unsupported` on this non-Apple-silicon workspace.\n\
             - Authors' launch numbers (`hoy.cua.ai/launch`) are unverified external claims and never pass/fail targets.\n\
             - Does not replace ChaosControl (`#5`) or Hubris emulator (`#21`), does not test VMM escapes, and is not a production admission path for Kiln or Lattice."
        )
        .expect("md write");
        md
    }
}

pub fn run_macos_vmm_parity_suite() -> Result<MacosVmmParitySuiteReport, String> {
    // Current workspace is Linux without a named Apple silicon host or licensed macOS guest image
    let current_workspace = HostAndImagePrerequisites {
        host_name: None,
        host_arch: "x86_64".into(),
        host_os: "linux".into(),
        host_macos_version: None,
        guest_macos_version: None,
        licensed_guest_image_sha256: None,
        same_guest_image_for_both_arms: true,
        execution_opt_in_enabled: false,
    };
    let workspace_gate = evaluate_host_prerequisites(&current_workspace);

    let author_claim_target_guard_rejected_5300ms =
        validate_no_author_claim_targets(Some(5_300)).is_err();
    validate_no_author_claim_targets(None)?;

    let model_hash = sha256_hex(b"pinned-llama-cpp-test-model-placeholder-v1");
    let gpu_probe_controls = vec![
        {
            let (o, r) = evaluate_guest_gpu_probe(&GuestGpuProbeRequest {
                arm: VmmArm::HoyHypervisorFramework,
                gpu_arm_enabled: false,
                host_llama_cpp_rev: "b5000".into(),
                guest_llama_cpp_rev: "b5000".into(),
                host_model_sha256: model_hash.clone(),
                guest_model_sha256: model_hash.clone(),
                metal_gpu_capable: false,
                experimental_gpu_unstable: false,
                attempted_silent_cpu_fallback: false,
            });
            ("default_off_gpu_arm".into(), o, r)
        },
        {
            let (o, r) = evaluate_guest_gpu_probe(&GuestGpuProbeRequest {
                arm: VmmArm::HoyHypervisorFramework,
                gpu_arm_enabled: true,
                host_llama_cpp_rev: "b5000".into(),
                guest_llama_cpp_rev: "b5000".into(),
                host_model_sha256: model_hash.clone(),
                guest_model_sha256: model_hash.clone(),
                metal_gpu_capable: false,
                experimental_gpu_unstable: true,
                attempted_silent_cpu_fallback: false,
            });
            (
                "unavailable_or_experimental_gpu_recorded_as_skip".into(),
                o,
                r,
            )
        },
        {
            let (o, r) = evaluate_guest_gpu_probe(&GuestGpuProbeRequest {
                arm: VmmArm::HoyHypervisorFramework,
                gpu_arm_enabled: true,
                host_llama_cpp_rev: "b5000".into(),
                guest_llama_cpp_rev: "b5000".into(),
                host_model_sha256: model_hash.clone(),
                guest_model_sha256: model_hash.clone(),
                metal_gpu_capable: false,
                experimental_gpu_unstable: false,
                attempted_silent_cpu_fallback: true,
            });
            ("negative_control_silent_cpu_fallback_rejected".into(), o, r)
        },
        {
            let (o, r) = evaluate_guest_gpu_probe(&GuestGpuProbeRequest {
                arm: VmmArm::AppleVirtualizationFramework,
                gpu_arm_enabled: true,
                host_llama_cpp_rev: "b5000".into(),
                guest_llama_cpp_rev: "b4999".into(),
                host_model_sha256: model_hash.clone(),
                guest_model_sha256: model_hash,
                metal_gpu_capable: true,
                experimental_gpu_unstable: false,
                attempted_silent_cpu_fallback: false,
            });
            (
                "negative_control_llama_cpp_version_mismatch_rejected".into(),
                o,
                r,
            )
        },
    ];

    // Synthetic dry-run fixture solely to validate complete failure-retaining reduction
    let dry_run_samples = vec![
        VmmDryRunSample {
            run_index: 1,
            arm: VmmArm::AppleVirtualizationFramework,
            outcome: TrialRunOutcome::CompletedValid,
            synthetic_boot_ticks: Some(60),
            synthetic_pause_ticks: Some(20),
            synthetic_restore_ticks: Some(25),
        },
        VmmDryRunSample {
            run_index: 2,
            arm: VmmArm::AppleVirtualizationFramework,
            outcome: TrialRunOutcome::CompletedValid,
            synthetic_boot_ticks: Some(62),
            synthetic_pause_ticks: Some(22),
            synthetic_restore_ticks: Some(26),
        },
        VmmDryRunSample {
            run_index: 3,
            arm: VmmArm::AppleVirtualizationFramework,
            outcome: TrialRunOutcome::FailedStart,
            synthetic_boot_ticks: None,
            synthetic_pause_ticks: None,
            synthetic_restore_ticks: None,
        },
        VmmDryRunSample {
            run_index: 1,
            arm: VmmArm::HoyHypervisorFramework,
            outcome: TrialRunOutcome::CompletedValid,
            synthetic_boot_ticks: Some(45),
            synthetic_pause_ticks: Some(10),
            synthetic_restore_ticks: Some(14),
        },
        VmmDryRunSample {
            run_index: 2,
            arm: VmmArm::HoyHypervisorFramework,
            outcome: TrialRunOutcome::CompletedValid,
            synthetic_boot_ticks: Some(47),
            synthetic_pause_ticks: Some(11),
            synthetic_restore_ticks: Some(15),
        },
        VmmDryRunSample {
            run_index: 3,
            arm: VmmArm::HoyHypervisorFramework,
            outcome: TrialRunOutcome::FailedInstall,
            synthetic_boot_ticks: None,
            synthetic_pause_ticks: None,
            synthetic_restore_ticks: None,
        },
    ];
    let contract_dry_run_summaries = vec![
        summarize_vmm_samples(VmmArm::AppleVirtualizationFramework, &dry_run_samples),
        summarize_vmm_samples(VmmArm::HoyHypervisorFramework, &dry_run_samples),
    ];

    let no_host = "requires named Apple silicon host and licensed macOS guest image";

    Ok(MacosVmmParitySuiteReport {
        schema: MACOS_VMM_PARITY_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_runtime_status: EvidenceClass::UnavailableExternalRuntime,
        workspace_gate,
        execution_default_off: true,
        guest_gpu_default_off: true,
        vmm_or_guest_image_bundled_in_repo: false,
        author_claim_target_guard_rejected_5300ms,
        gpu_probe_controls,
        live_boot_to_ssh_ms: EvidenceValue::Unsupported {
            reason: no_host.into(),
        },
        live_snapshot_pause_ms: EvidenceValue::Unsupported {
            reason: no_host.into(),
        },
        live_snapshot_restore_ms: EvidenceValue::Unsupported {
            reason: no_host.into(),
        },
        live_gpu_prompt_tok_per_s: EvidenceValue::Unsupported {
            reason: "guest-GPU arm is default-off and requires Apple silicon host capability probe"
                .into(),
        },
        live_gpu_gen_tok_per_s: EvidenceValue::Unsupported {
            reason: "guest-GPU arm is default-off and requires Apple silicon host capability probe"
                .into(),
        },
        contract_dry_run_summaries,
    })
}
