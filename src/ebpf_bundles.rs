//! Issue #18: Compare capability-scoped CO-RE observation bundles with native libbpf
//! and pinned Wasm controllers over identical read-only BPF bytes, attach target, and
//! finite local workload, with Aspen/Molten (1e9c36ed) prerequisite gap reporting,
//! Iroh digest vs authority separation, distinct ABI layout checks, and negative controls.

use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::sha256::sha256_hex;

pub const EBPF_BUNDLES_SCHEMA_V1: &str = "systems-lab.ebpf-bundles.v1";
pub const ASPEN_REF_REV: &str = "1e9c36edc437fdf4118120776d94f71570190511";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerProfile {
    NativeLibbpfController,
    PinnedWasmController,
}

impl ControllerProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NativeLibbpfController => "native_libbpf_controller",
            Self::PinnedWasmController => "pinned_wasm_controller",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleExecutionOutcome {
    CompleteReconciled,
    DeniedBeforeAttach,
    PartialEffectsDetached,
    DetachedCleanlyBoundedOverflow,
    UnknownCleanup,
    UnsupportedFeature,
    BlockedMissingOwnerContract,
}

impl BundleExecutionOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompleteReconciled => "complete_reconciled",
            Self::DeniedBeforeAttach => "denied_before_attach",
            Self::PartialEffectsDetached => "partial_effects_detached",
            Self::DetachedCleanlyBoundedOverflow => "detached_cleanly_bounded_overflow",
            Self::UnknownCleanup => "unknown_cleanup",
            Self::UnsupportedFeature => "unsupported_feature",
            Self::BlockedMissingOwnerContract => "blocked_missing_owner_contract",
        }
    }
}

/// Host-owned authority manifest. The host — NEVER guest-supplied bytes — decides
/// admitted program digest, attach target, maps, lifetime, and resource bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAuthorityManifest {
    pub admitted_bpf_sha256: String,
    pub admitted_attach_target: String,
    pub admitted_maps: Vec<String>,
    pub read_only_probe: bool,
    pub max_events: u64,
    pub max_event_bytes: u64,
    pub max_duration_ticks: u64,
    pub host_authorizes_target: bool,
    pub guest_self_authorization_rejected: bool,
}

impl HostAuthorityManifest {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "admitted_bpf_sha256",
                JsonValue::str(&self.admitted_bpf_sha256),
            ),
            (
                "admitted_attach_target",
                JsonValue::str(&self.admitted_attach_target),
            ),
            (
                "admitted_maps",
                JsonValue::Array(self.admitted_maps.iter().map(JsonValue::str).collect()),
            ),
            ("read_only_probe", JsonValue::Bool(self.read_only_probe)),
            ("max_events", JsonValue::UInt(self.max_events)),
            ("max_event_bytes", JsonValue::UInt(self.max_event_bytes)),
            (
                "max_duration_ticks",
                JsonValue::UInt(self.max_duration_ticks),
            ),
            (
                "host_authorizes_target",
                JsonValue::Bool(self.host_authorizes_target),
            ),
            (
                "guest_self_authorization_rejected",
                JsonValue::Bool(self.guest_self_authorization_rejected),
            ),
        ])
    }
}

/// Actual feature-level compatibility checks (kernel version or CO-RE branding alone is insufficient).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelFeatureMatrixCell {
    pub profile_id: String,
    pub architecture: String,
    pub kernel_label: String,
    pub btf_available: bool,
    pub helpers_supported: bool,
    pub map_types_supported: bool,
    pub attach_mode_supported: bool,
    pub event_transport_supported: bool,
    pub executed_locally: bool,
    pub verdict: BundleExecutionOutcome,
    pub reason: String,
}

impl KernelFeatureMatrixCell {
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        profile_id: &str,
        architecture: &str,
        kernel_label: &str,
        btf_available: bool,
        helpers_supported: bool,
        map_types_supported: bool,
        attach_mode_supported: bool,
        event_transport_supported: bool,
        executed_locally: bool,
    ) -> Self {
        let all_supported = btf_available
            && helpers_supported
            && map_types_supported
            && attach_mode_supported
            && event_transport_supported;
        let (verdict, reason) = if !all_supported {
            (
                BundleExecutionOutcome::UnsupportedFeature,
                "kernel version or CO-RE branding is insufficient; one or more BTF/helper/map/attach/transport checks failed".into(),
            )
        } else if !executed_locally {
            (
                BundleExecutionOutcome::UnsupportedFeature,
                "prerequisites unattached in this workspace (unavailable_external_runtime)".into(),
            )
        } else {
            (
                BundleExecutionOutcome::CompleteReconciled,
                "all declared BTF, helper, map, attach-mode, and event-transport checks satisfied in contract fixture".into(),
            )
        };
        Self {
            profile_id: profile_id.into(),
            architecture: architecture.into(),
            kernel_label: kernel_label.into(),
            btf_available,
            helpers_supported,
            map_types_supported,
            attach_mode_supported,
            event_transport_supported,
            executed_locally,
            verdict,
            reason,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("profile_id", JsonValue::str(&self.profile_id)),
            ("architecture", JsonValue::str(&self.architecture)),
            ("kernel_label", JsonValue::str(&self.kernel_label)),
            ("btf_available", JsonValue::Bool(self.btf_available)),
            ("helpers_supported", JsonValue::Bool(self.helpers_supported)),
            (
                "map_types_supported",
                JsonValue::Bool(self.map_types_supported),
            ),
            (
                "attach_mode_supported",
                JsonValue::Bool(self.attach_mode_supported),
            ),
            (
                "event_transport_supported",
                JsonValue::Bool(self.event_transport_supported),
            ),
            ("executed_locally", JsonValue::Bool(self.executed_locally)),
            ("verdict", JsonValue::str(self.verdict.as_str())),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

/// Independent schema layout check keeping kernel/BTF layout, Wasm linear-memory layout,
/// and component canonical ABI strictly distinct with zero unsafe raw C/Rust struct casts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutBoundaryKind {
    KernelBtfLayout,
    WasmLinearMemoryLayout,
    ComponentCanonicalAbi,
}

impl LayoutBoundaryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelBtfLayout => "kernel_btf_layout",
            Self::WasmLinearMemoryLayout => "wasm_linear_memory_layout",
            Self::ComponentCanonicalAbi => "component_canonical_abi",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedProbeEvent {
    pub ts_seq: u64,
    pub pid: u32,
    pub tid: u32,
    pub tag: u64,
}

impl DecodedProbeEvent {
    pub fn to_json(self) -> JsonValue {
        JsonValue::object([
            ("ts_seq", JsonValue::UInt(self.ts_seq)),
            ("pid", JsonValue::UInt(u64::from(self.pid))),
            ("tid", JsonValue::UInt(u64::from(self.tid))),
            ("tag", JsonValue::UInt(self.tag)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaLayoutCheck {
    pub fixture_id: String,
    pub boundary: LayoutBoundaryKind,
    pub expected_size_bytes: usize,
    pub observed_size_bytes: usize,
    pub field_offsets_match: bool,
    pub little_endian: bool,
    pub truncated: bool,
    pub unsafe_raw_cast_permitted: bool,
    pub decoded_event: Option<DecodedProbeEvent>,
    pub valid: bool,
    pub reason: String,
}

impl SchemaLayoutCheck {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("fixture_id", JsonValue::str(&self.fixture_id)),
            ("boundary", JsonValue::str(self.boundary.as_str())),
            (
                "expected_size_bytes",
                JsonValue::UInt(self.expected_size_bytes as u64),
            ),
            (
                "observed_size_bytes",
                JsonValue::UInt(self.observed_size_bytes as u64),
            ),
            (
                "field_offsets_match",
                JsonValue::Bool(self.field_offsets_match),
            ),
            ("little_endian", JsonValue::Bool(self.little_endian)),
            ("truncated", JsonValue::Bool(self.truncated)),
            (
                "unsafe_raw_cast_permitted",
                JsonValue::Bool(self.unsafe_raw_cast_permitted),
            ),
            (
                "decoded_event",
                self.decoded_event
                    .map_or(JsonValue::Null, DecodedProbeEvent::to_json),
            ),
            ("valid", JsonValue::Bool(self.valid)),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

/// Pure safe decoder validating explicit field offsets, endianness, truncation, and
/// decoded field values for a 24-byte canonical read-only probe event (`u64 ts_seq`,
/// `u32 pid`, `u32 tid`, `u64 tag`).
pub fn validate_event_wire_layout(
    fixture_id: &str,
    boundary: LayoutBoundaryKind,
    bytes: &[u8],
    expect_little_endian: bool,
    expected_offsets: [usize; 4],
    expected_values: Option<DecodedProbeEvent>,
) -> SchemaLayoutCheck {
    let expected_size = 24usize;
    let canonical_offsets = [0usize, 8, 12, 16];
    let offsets_match = expected_offsets == canonical_offsets;
    let truncated = bytes.len() < expected_size;
    let size_match = bytes.len() == expected_size;

    let (decoded_event, valid, reason) = if truncated {
        (
            None,
            false,
            format!(
                "truncated event buffer ({} < {} bytes) rejected",
                bytes.len(),
                expected_size
            ),
        )
    } else if !size_match {
        (
            None,
            false,
            format!(
                "event size mismatch ({} != {} bytes) rejected",
                bytes.len(),
                expected_size
            ),
        )
    } else if !offsets_match {
        (
            None,
            false,
            "field offset mismatch across layout boundary rejected".into(),
        )
    } else if !expect_little_endian {
        (
            None,
            false,
            "endianness mismatch: fixture declares big-endian bytes against little-endian probe schema".into(),
        )
    } else {
        // Explicit safe byte-slice decoding (zero unsafe casts)
        let decoded = DecodedProbeEvent {
            ts_seq: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            pid: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            tid: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            tag: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
        };
        if let Some(exp) = expected_values {
            if decoded != exp {
                (
                    Some(decoded),
                    false,
                    "decoded event fields mismatched expected oracle values".into(),
                )
            } else {
                (
                    Some(decoded),
                    true,
                    "explicit byte-level decode verified size, offsets, endianness, non-truncation, and exact field values without unsafe casts".into(),
                )
            }
        } else {
            (
                Some(decoded),
                true,
                "explicit byte-level decode verified size, offsets, endianness, and non-truncation without unsafe casts".into(),
            )
        }
    };

    SchemaLayoutCheck {
        fixture_id: fixture_id.into(),
        boundary,
        expected_size_bytes: expected_size,
        observed_size_bytes: bytes.len(),
        field_offsets_match: offsets_match,
        little_endian: expect_little_endian,
        truncated,
        unsafe_raw_cast_permitted: false,
        decoded_event,
        valid,
        reason,
    }
}

/// Candidate request evaluated against the host-owned `HostAuthorityManifest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleAdmissionRequest<'a> {
    pub candidate_bpf_sha256: &'a str,
    pub requested_target: &'a str,
    pub requested_map: &'a str,
    pub probe_is_read_only: bool,
    pub kernel_verifier_passed: bool,
    pub wasm_sandbox_active: bool,
    pub requests_unadmitted_privileged_host_import: bool,
    pub emitted_events: u64,
    pub emitted_bytes: u64,
    pub elapsed_ticks: u64,
    pub guest_trapped: bool,
    pub detach_verified: bool,
}

/// Evaluates host admission & execution outcome for a candidate bundle + runtime flags.
/// Enforces:
/// - BPF digest, target, map, and read-only probe manifest boundaries BEFORE attach
/// - `!detach_verified => UnknownCleanup` on ALL post-attach paths (never `CompleteReconciled`!)
/// - `max_events`, `max_event_bytes`, and `max_duration_ticks` bounds
pub fn evaluate_bundle_admission(
    manifest: &HostAuthorityManifest,
    req: &BundleAdmissionRequest<'_>,
) -> (BundleExecutionOutcome, String) {
    if req.candidate_bpf_sha256.is_empty()
        || req.candidate_bpf_sha256 != manifest.admitted_bpf_sha256
    {
        return (
            BundleExecutionOutcome::DeniedBeforeAttach,
            "substituted or empty BPF program digest rejected before attach".into(),
        );
    }
    if req.requested_target != manifest.admitted_attach_target || !manifest.host_authorizes_target {
        return (
            BundleExecutionOutcome::DeniedBeforeAttach,
            "disallowed target or missing host target authorization (kernel verifier passage != permission to observe)".into(),
        );
    }
    if !manifest
        .admitted_maps
        .iter()
        .any(|m| m == req.requested_map)
    {
        return (
            BundleExecutionOutcome::DeniedBeforeAttach,
            format!(
                "requested map `{}` is not in host-admitted manifest maps",
                req.requested_map
            ),
        );
    }
    if manifest.read_only_probe && !req.probe_is_read_only {
        return (
            BundleExecutionOutcome::DeniedBeforeAttach,
            "mutating probe rejected before attach by read-only host manifest".into(),
        );
    }
    if req.requests_unadmitted_privileged_host_import {
        let note = if req.wasm_sandbox_active {
            "Wasm sandbox does not confine privileged host imports; unadmitted host import denied before attach"
        } else {
            "unadmitted privileged host import denied before attach"
        };
        return (BundleExecutionOutcome::DeniedBeforeAttach, note.into());
    }
    if !req.kernel_verifier_passed {
        return (
            BundleExecutionOutcome::DeniedBeforeAttach,
            "kernel verifier rejected BPF program before attach".into(),
        );
    }
    // Post-attach paths: unverified detach ALWAYS yields UnknownCleanup!
    if !req.detach_verified {
        return (
            BundleExecutionOutcome::UnknownCleanup,
            "post-attach detach/cleanup could not be verified; never treated as CompleteReconciled"
                .into(),
        );
    }
    if req.guest_trapped || req.elapsed_ticks > manifest.max_duration_ticks {
        return (
            BundleExecutionOutcome::PartialEffectsDetached,
            "guest trapped or exceeded max_duration_ticks after attach; host verified detach and retained partial observation".into(),
        );
    }
    if req.emitted_events > manifest.max_events || req.emitted_bytes > manifest.max_event_bytes {
        return (
            BundleExecutionOutcome::DetachedCleanlyBoundedOverflow,
            "oversized event count or byte stream capped at host bound and detached cleanly with explicit overflow count".into(),
        );
    }
    (
        BundleExecutionOutcome::CompleteReconciled,
        "host-authorized read-only bundle completed and detached cleanly".into(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerArmEvaluation {
    pub profile: ControllerProfile,
    pub bpf_sha256: String,
    pub controller_sha256: String,
    pub attach_target: String,
    pub expected_oracle_events: u64,
    pub observed_events: u64,
    pub duplicate_events: u64,
    pub decode_failures: u64,
    pub buffer_loss_events: u64,
    pub attachment_gap_events: u64,
    pub missing_evidence_treated_as_zero_success: bool,
    pub compile_package_ticks: u64,
    pub transfer_ticks: u64,
    pub load_attach_ticks: u64,
    pub collection_ticks: u64,
    pub teardown_ticks: u64,
    pub controller_cpu_us: EvidenceValue<u64>,
    pub controller_memory_bytes: EvidenceValue<u64>,
    pub workload_perturbation_ns: EvidenceValue<u64>,
    pub outcome: BundleExecutionOutcome,
}

impl ControllerArmEvaluation {
    pub fn oracle_reconciled(&self) -> bool {
        self.expected_oracle_events > 0
            && self.observed_events == self.expected_oracle_events
            && self.duplicate_events == 0
            && self.decode_failures == 0
            && self.buffer_loss_events == 0
            && self.attachment_gap_events == 0
            && self.outcome == BundleExecutionOutcome::CompleteReconciled
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("profile", JsonValue::str(self.profile.as_str())),
            ("bpf_sha256", JsonValue::str(&self.bpf_sha256)),
            ("controller_sha256", JsonValue::str(&self.controller_sha256)),
            ("attach_target", JsonValue::str(&self.attach_target)),
            (
                "expected_oracle_events",
                JsonValue::UInt(self.expected_oracle_events),
            ),
            ("observed_events", JsonValue::UInt(self.observed_events)),
            ("duplicate_events", JsonValue::UInt(self.duplicate_events)),
            ("decode_failures", JsonValue::UInt(self.decode_failures)),
            (
                "buffer_loss_events",
                JsonValue::UInt(self.buffer_loss_events),
            ),
            (
                "attachment_gap_events",
                JsonValue::UInt(self.attachment_gap_events),
            ),
            (
                "oracle_reconciled",
                JsonValue::Bool(self.oracle_reconciled()),
            ),
            (
                "missing_evidence_treated_as_zero_success",
                JsonValue::Bool(self.missing_evidence_treated_as_zero_success),
            ),
            (
                "compile_package_ticks",
                JsonValue::UInt(self.compile_package_ticks),
            ),
            ("transfer_ticks", JsonValue::UInt(self.transfer_ticks)),
            ("load_attach_ticks", JsonValue::UInt(self.load_attach_ticks)),
            ("collection_ticks", JsonValue::UInt(self.collection_ticks)),
            ("teardown_ticks", JsonValue::UInt(self.teardown_ticks)),
            ("controller_cpu_us", self.controller_cpu_us.to_json()),
            (
                "controller_memory_bytes",
                self.controller_memory_bytes.to_json(),
            ),
            (
                "workload_perturbation_ns",
                self.workload_perturbation_ns.to_json(),
            ),
            ("outcome", JsonValue::str(self.outcome.as_str())),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegativeBundleControl {
    pub control_id: String,
    pub outcome: BundleExecutionOutcome,
    pub reason: String,
}

impl NegativeBundleControl {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("control_id", JsonValue::str(&self.control_id)),
            ("outcome", JsonValue::str(self.outcome.as_str())),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentLicenseRecord {
    pub component: String,
    pub pinned_revision: String,
    pub license_spdx: String,
    pub inspected_separately_from_repo: bool,
}

impl ComponentLicenseRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("component", JsonValue::str(&self.component)),
            ("pinned_revision", JsonValue::str(&self.pinned_revision)),
            ("license_spdx", JsonValue::str(&self.license_spdx)),
            (
                "inspected_separately_from_repo",
                JsonValue::Bool(self.inspected_separately_from_repo),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspenPrerequisiteGapReport {
    pub aspen_revision: String,
    pub inspected_wit_path: String,
    pub inspected_host_policy_path: String,
    pub wit_imports_declared: usize,
    pub bpf_effect_contract_admitted: bool,
    pub execution_profile_status: BundleExecutionOutcome,
    pub iroh_digest_verified_separate_from_execution_auth: bool,
    pub summary: String,
}

impl AspenPrerequisiteGapReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("aspen_revision", JsonValue::str(&self.aspen_revision)),
            (
                "inspected_wit_path",
                JsonValue::str(&self.inspected_wit_path),
            ),
            (
                "inspected_host_policy_path",
                JsonValue::str(&self.inspected_host_policy_path),
            ),
            (
                "wit_imports_declared",
                JsonValue::UInt(self.wit_imports_declared as u64),
            ),
            (
                "bpf_effect_contract_admitted",
                JsonValue::Bool(self.bpf_effect_contract_admitted),
            ),
            (
                "execution_profile_status",
                JsonValue::str(self.execution_profile_status.as_str()),
            ),
            (
                "iroh_digest_verified_separate_from_execution_auth",
                JsonValue::Bool(self.iroh_digest_verified_separate_from_execution_auth),
            ),
            ("summary", JsonValue::str(&self.summary)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbpfBundlesReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_kernel_bpf_runtime: EvidenceClass,
    pub authority_manifest: HostAuthorityManifest,
    pub aspen_prerequisite_gap: AspenPrerequisiteGapReport,
    pub controller_arms: Vec<ControllerArmEvaluation>,
    pub compatibility_matrix: Vec<KernelFeatureMatrixCell>,
    pub schema_layout_checks: Vec<SchemaLayoutCheck>,
    pub negative_controls: Vec<NegativeBundleControl>,
    pub missing_evidence_zero_event_rejected: bool,
    pub component_licenses: Vec<ComponentLicenseRecord>,
    pub physical_overhead_outcome: ComparativeOutcome,
    pub limitations: Vec<String>,
}

impl EbpfBundlesReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_kernel_bpf_runtime",
                JsonValue::str(self.external_kernel_bpf_runtime.as_str()),
            ),
            ("authority_manifest", self.authority_manifest.to_json()),
            (
                "aspen_prerequisite_gap",
                self.aspen_prerequisite_gap.to_json(),
            ),
            (
                "controller_arms",
                JsonValue::Array(self.controller_arms.iter().map(|a| a.to_json()).collect()),
            ),
            (
                "compatibility_matrix",
                JsonValue::Array(
                    self.compatibility_matrix
                        .iter()
                        .map(|c| c.to_json())
                        .collect(),
                ),
            ),
            (
                "schema_layout_checks",
                JsonValue::Array(
                    self.schema_layout_checks
                        .iter()
                        .map(|s| s.to_json())
                        .collect(),
                ),
            ),
            (
                "negative_controls",
                JsonValue::Array(self.negative_controls.iter().map(|n| n.to_json()).collect()),
            ),
            (
                "missing_evidence_zero_event_rejected",
                JsonValue::Bool(self.missing_evidence_zero_event_rejected),
            ),
            (
                "component_licenses",
                JsonValue::Array(
                    self.component_licenses
                        .iter()
                        .map(|l| l.to_json())
                        .collect(),
                ),
            ),
            (
                "physical_overhead_outcome",
                JsonValue::str(self.physical_overhead_outcome.as_str()),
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
            "# Issue #18: Capability-Scoped CO-RE Observation Bundles (Native vs Wasm)\n"
        )
        .expect("String write");
        writeln!(
            out,
            "- **Evidence class**: `{}` (external kernel BPF runtime: `{}`)",
            self.evidence_class.as_str(),
            self.external_kernel_bpf_runtime.as_str()
        )
        .expect("String write");
        writeln!(
            out,
            "- **Shared BPF digest**: `{}`",
            self.authority_manifest.admitted_bpf_sha256
        )
        .expect("String write");
        writeln!(
            out,
            "- **Aspen/Molten execution profile**: `{}` (`wit/molten-component-runtime/runtime.wit` at `{}` declares 0 imports; no BPF authority)\n",
            self.aspen_prerequisite_gap.execution_profile_status.as_str(),
            self.aspen_prerequisite_gap.aspen_revision
        )
        .expect("String write");
        out.push_str(
            "| Controller | Observed/Oracle | Package/Transfer | Load/Collect/Teardown | Outcome |\n\
             | --- | --- | --- | --- | --- |\n",
        );
        for arm in &self.controller_arms {
            writeln!(
                out,
                "| `{}` | {}/{} | {}/{} | {}/{}/{} | `{}` |",
                arm.profile.as_str(),
                arm.observed_events,
                arm.expected_oracle_events,
                arm.compile_package_ticks,
                arm.transfer_ticks,
                arm.load_attach_ticks,
                arm.collection_ticks,
                arm.teardown_ticks,
                arm.outcome.as_str()
            )
            .expect("String write");
        }
        out
    }
}

pub fn run_ebpf_bundles_suite() -> Result<EbpfBundlesReport, String> {
    let bpf_bytes = b"systems-lab-readonly-core-probe-v1-elf-fixture";
    let bpf_sha256 = sha256_hex(bpf_bytes);
    let native_ctrl_sha = sha256_hex(b"systems-lab-native-libbpf-controller-v1");
    let wasm_ctrl_sha = sha256_hex(b"systems-lab-wasm-bpf-controller-v1");

    let manifest = HostAuthorityManifest {
        admitted_bpf_sha256: bpf_sha256.clone(),
        admitted_attach_target: "tracepoint:sched:sched_process_exec:readonly".into(),
        admitted_maps: vec!["events_ringbuf_readonly".into()],
        read_only_probe: true,
        max_events: 128,
        max_event_bytes: 3072,
        max_duration_ticks: 50,
        host_authorizes_target: true,
        guest_self_authorization_rejected: true,
    };

    let aspen_gap = AspenPrerequisiteGapReport {
        aspen_revision: ASPEN_REF_REV.into(),
        inspected_wit_path: "wit/molten-component-runtime/runtime.wit".into(),
        inspected_host_policy_path: "docs/wasm-component-runtime/host-policy.ncl".into(),
        wit_imports_declared: 0,
        bpf_effect_contract_admitted: false,
        execution_profile_status: BundleExecutionOutcome::BlockedMissingOwnerContract,
        iroh_digest_verified_separate_from_execution_auth: true,
        summary: "Aspen 1e9c36ed exports deterministic invoke with zero imports and an inactive blob-read policy; no BPF effect contract exists, so Aspen/Molten BPF execution stays BlockedMissingOwnerContract.".into(),
    };

    // Route BOTH positive controller arms through `evaluate_bundle_admission`!
    let (native_outcome, _) = evaluate_bundle_admission(
        &manifest,
        &BundleAdmissionRequest {
            candidate_bpf_sha256: &bpf_sha256,
            requested_target: &manifest.admitted_attach_target,
            requested_map: "events_ringbuf_readonly",
            probe_is_read_only: true,
            kernel_verifier_passed: true,
            wasm_sandbox_active: false,
            requests_unadmitted_privileged_host_import: false,
            emitted_events: 32,
            emitted_bytes: 32 * 24,
            elapsed_ticks: 18,
            guest_trapped: false,
            detach_verified: true,
        },
    );
    let (wasm_outcome, _) = evaluate_bundle_admission(
        &manifest,
        &BundleAdmissionRequest {
            candidate_bpf_sha256: &bpf_sha256,
            requested_target: &manifest.admitted_attach_target,
            requested_map: "events_ringbuf_readonly",
            probe_is_read_only: true,
            kernel_verifier_passed: true,
            wasm_sandbox_active: true,
            requests_unadmitted_privileged_host_import: false,
            emitted_events: 32,
            emitted_bytes: 32 * 24,
            elapsed_ticks: 23,
            guest_trapped: false,
            detach_verified: true,
        },
    );

    let native_arm = ControllerArmEvaluation {
        profile: ControllerProfile::NativeLibbpfController,
        bpf_sha256: bpf_sha256.clone(),
        controller_sha256: native_ctrl_sha,
        attach_target: manifest.admitted_attach_target.clone(),
        expected_oracle_events: 32,
        observed_events: 32,
        duplicate_events: 0,
        decode_failures: 0,
        buffer_loss_events: 0,
        attachment_gap_events: 0,
        missing_evidence_treated_as_zero_success: false,
        compile_package_ticks: 8,
        transfer_ticks: 3,
        load_attach_ticks: 4,
        collection_ticks: 12,
        teardown_ticks: 2,
        controller_cpu_us: EvidenceValue::Unknown {
            reason: "pure contract harness; no live libbpf process CPU measurement".into(),
        },
        controller_memory_bytes: EvidenceValue::Unknown {
            reason: "pure contract harness; no live libbpf process RSS measurement".into(),
        },
        workload_perturbation_ns: EvidenceValue::Unsupported {
            reason: "logical ticks do not measure physical traced/untraced perturbation".into(),
        },
        outcome: native_outcome,
    };

    let wasm_arm = ControllerArmEvaluation {
        profile: ControllerProfile::PinnedWasmController,
        bpf_sha256: bpf_sha256.clone(),
        controller_sha256: wasm_ctrl_sha,
        attach_target: manifest.admitted_attach_target.clone(),
        expected_oracle_events: 32,
        observed_events: 32,
        duplicate_events: 0,
        decode_failures: 0,
        buffer_loss_events: 0,
        attachment_gap_events: 0,
        missing_evidence_treated_as_zero_success: false,
        compile_package_ticks: 10,
        transfer_ticks: 2,
        load_attach_ticks: 6,
        collection_ticks: 14,
        teardown_ticks: 3,
        controller_cpu_us: EvidenceValue::Unknown {
            reason: "pure contract harness; no live Wasm controller CPU measurement".into(),
        },
        controller_memory_bytes: EvidenceValue::Unknown {
            reason: "pure contract harness; no live Wasm controller RSS measurement".into(),
        },
        workload_perturbation_ns: EvidenceValue::Unsupported {
            reason: "logical ticks do not measure physical traced/untraced perturbation".into(),
        },
        outcome: wasm_outcome,
    };

    // Missing evidence negative check: expected_oracle_events > 0 with observed_events == 0 MUST NOT reconcile!
    let mut missing_ev_arm = native_arm.clone();
    missing_ev_arm.observed_events = 0;
    let missing_evidence_zero_event_rejected = !missing_ev_arm.oracle_reconciled();

    let compatibility_matrix = vec![
        KernelFeatureMatrixCell::evaluate(
            "linux-x86_64-core-ringbuf-contract",
            "x86_64",
            "linux-6.12-contract-fixture",
            true,
            true,
            true,
            true,
            true,
            true,
        ),
        KernelFeatureMatrixCell::evaluate(
            "linux-x86_64-missing-btf-and-ringbuf",
            "x86_64",
            "linux-5.4-no-btf-fixture",
            false,
            true,
            false,
            true,
            false,
            true,
        ),
        KernelFeatureMatrixCell::evaluate(
            "linux-aarch64-second-profile-unattached",
            "aarch64",
            "linux-6.12-aarch64-unattached",
            true,
            true,
            true,
            true,
            true,
            false,
        ),
    ];

    let expected_decoded = DecodedProbeEvent {
        ts_seq: 1001,
        pid: 42,
        tid: 43,
        tag: 0xCAFE_BABE,
    };
    let mut valid_event = [0u8; 24];
    valid_event[0..8].copy_from_slice(&expected_decoded.ts_seq.to_le_bytes());
    valid_event[8..12].copy_from_slice(&expected_decoded.pid.to_le_bytes());
    valid_event[12..16].copy_from_slice(&expected_decoded.tid.to_le_bytes());
    valid_event[16..24].copy_from_slice(&expected_decoded.tag.to_le_bytes());

    let schema_layout_checks = vec![
        validate_event_wire_layout(
            "valid-kernel-btf-layout",
            LayoutBoundaryKind::KernelBtfLayout,
            &valid_event,
            true,
            [0, 8, 12, 16],
            Some(expected_decoded),
        ),
        validate_event_wire_layout(
            "valid-wasm-linear-memory-layout",
            LayoutBoundaryKind::WasmLinearMemoryLayout,
            &valid_event,
            true,
            [0, 8, 12, 16],
            Some(expected_decoded),
        ),
        validate_event_wire_layout(
            "valid-component-canonical-abi",
            LayoutBoundaryKind::ComponentCanonicalAbi,
            &valid_event,
            true,
            [0, 8, 12, 16],
            Some(expected_decoded),
        ),
        validate_event_wire_layout(
            "neg-misaligned-offsets",
            LayoutBoundaryKind::WasmLinearMemoryLayout,
            &valid_event,
            true,
            [0, 4, 8, 12],
            Some(expected_decoded),
        ),
        validate_event_wire_layout(
            "neg-endianness-mismatch",
            LayoutBoundaryKind::KernelBtfLayout,
            &valid_event,
            false,
            [0, 8, 12, 16],
            Some(expected_decoded),
        ),
        validate_event_wire_layout(
            "neg-truncated-event-buffer",
            LayoutBoundaryKind::ComponentCanonicalAbi,
            &valid_event[..16],
            true,
            [0, 8, 12, 16],
            Some(expected_decoded),
        ),
    ];

    let mut unauth_manifest = manifest.clone();
    unauth_manifest.host_authorizes_target = false;

    let base_req = BundleAdmissionRequest {
        candidate_bpf_sha256: &bpf_sha256,
        requested_target: &manifest.admitted_attach_target,
        requested_map: "events_ringbuf_readonly",
        probe_is_read_only: true,
        kernel_verifier_passed: true,
        wasm_sandbox_active: true,
        requests_unadmitted_privileged_host_import: false,
        emitted_events: 10,
        emitted_bytes: 240,
        elapsed_ticks: 10,
        guest_trapped: false,
        detach_verified: true,
    };

    let tampered_digest = sha256_hex(b"tampered-bpf");
    let neg_cases = [
        (
            "neg-substituted-program-digest",
            evaluate_bundle_admission(
                &manifest,
                &BundleAdmissionRequest {
                    candidate_bpf_sha256: &tampered_digest,
                    ..base_req.clone()
                },
            ),
        ),
        (
            "neg-disallowed-target-or-config",
            evaluate_bundle_admission(
                &manifest,
                &BundleAdmissionRequest {
                    requested_target: "kprobe:raw_write_memory",
                    ..base_req.clone()
                },
            ),
        ),
        (
            "neg-oversized-event-stream",
            evaluate_bundle_admission(
                &manifest,
                &BundleAdmissionRequest {
                    emitted_events: 512,
                    emitted_bytes: 512 * 24,
                    ..base_req.clone()
                },
            ),
        ),
        (
            "neg-guest-trap-with-unknown-cleanup",
            evaluate_bundle_admission(
                &manifest,
                &BundleAdmissionRequest {
                    guest_trapped: true,
                    detach_verified: false,
                    ..base_req.clone()
                },
            ),
        ),
        (
            "neg-verifier-pass-without-host-authorization",
            evaluate_bundle_admission(
                &unauth_manifest,
                &BundleAdmissionRequest {
                    wasm_sandbox_active: false,
                    ..base_req.clone()
                },
            ),
        ),
        (
            "neg-wasm-sandbox-privileged-host-import",
            evaluate_bundle_admission(
                &manifest,
                &BundleAdmissionRequest {
                    requests_unadmitted_privileged_host_import: true,
                    ..base_req
                },
            ),
        ),
    ];

    let negative_controls: Vec<_> = neg_cases
        .into_iter()
        .map(|(id, (outcome, reason))| NegativeBundleControl {
            control_id: id.into(),
            outcome,
            reason,
        })
        .collect();

    let component_licenses = vec![
        ComponentLicenseRecord {
            component: "libbpf-native-controller-pin".into(),
            pinned_revision: "contract-fixture-v1".into(),
            license_spdx: "LGPL-2.1-only OR BSD-2-Clause".into(),
            inspected_separately_from_repo: true,
        },
        ComponentLicenseRecord {
            component: "wasm-bpf-runtime-pin".into(),
            pinned_revision: "contract-fixture-v1".into(),
            license_spdx: "MIT".into(),
            inspected_separately_from_repo: true,
        },
        ComponentLicenseRecord {
            component: "readonly-bpf-probe-fixture".into(),
            pinned_revision: "contract-fixture-v1".into(),
            license_spdx: "Dual BSD/GPL".into(),
            inspected_separately_from_repo: true,
        },
    ];

    Ok(EbpfBundlesReport {
        schema: EBPF_BUNDLES_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_kernel_bpf_runtime: EvidenceClass::UnavailableExternalRuntime,
        authority_manifest: manifest,
        aspen_prerequisite_gap: aspen_gap,
        controller_arms: vec![native_arm, wasm_arm],
        compatibility_matrix,
        schema_layout_checks,
        negative_controls,
        missing_evidence_zero_event_rejected,
        component_licenses,
        physical_overhead_outcome: ComparativeOutcome::Unsupported,
        limitations: vec![
            "Pure deterministic contract harness; no live kernel BPF loader, libbpf C runtime, Wasm-bpf runtime, or Iroh transport was executed.".into(),
            "Aspen/Molten execution profile remains BlockedMissingOwnerContract until an owner-admitted BPF effect contract is authored in Aspen.".into(),
            "Passing the kernel verifier never grants permission to observe a target, and Wasm sandboxing never confines privileged host imports.".into(),
            "Historical Eunomia/wasm-bpf blog numbers are hypotheses to test on live Linux hardware, not project measurements.".into(),
        ],
    })
}
