//! Issue #2: Exact Kiln, Lattice, and Molten bindings in a bounded composition
//! pilot, NVIDIA multi-harness contract comparison (Animus / NeMo Fabric /
//! NeMo Relay), and Oxide Lockstep read-only cross-repository cohort preflight.

use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;

/// Exact owner identity join tuple without credentials or raw backend handles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositionBinding {
    pub task_id: String,
    pub workflow_id: String,
    pub work_id: String,
    pub attempt_id: String,
    pub fence: u64,
    pub worker_incarnation: String,
    pub execution_allocation_id: String,
    pub service_generation: u64,
    pub deployment_generation: String,
    pub model_id: Option<String>,
    pub executable_id: String,
    pub backend_id: String,
    pub physical_placement: EvidenceValue<u64>,
    pub gpu_reservation_mib: Option<u64>,
    pub request_usage_units: EvidenceValue<u64>,
}

impl CompositionBinding {
    pub fn validate_no_secrets_or_handles(&self) -> Result<(), String> {
        let fields = [
            &self.task_id,
            &self.workflow_id,
            &self.work_id,
            &self.attempt_id,
            &self.worker_incarnation,
            &self.execution_allocation_id,
            &self.deployment_generation,
            &self.executable_id,
            &self.backend_id,
        ];
        for f in fields {
            if f.is_empty() {
                return Err("composition binding fields must be non-empty".into());
            }
            if f.contains("Bearer ")
                || f.starts_with("sk-")
                || f.contains("sk-live-")
                || f.contains("fd://")
                || f.contains("handle://")
            {
                return Err(format!(
                    "forbidden credential or raw backend handle in binding: {f}"
                ));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("task_id", JsonValue::str(&self.task_id)),
            ("workflow_id", JsonValue::str(&self.workflow_id)),
            ("work_id", JsonValue::str(&self.work_id)),
            ("attempt_id", JsonValue::str(&self.attempt_id)),
            ("fence", JsonValue::UInt(self.fence)),
            (
                "worker_incarnation",
                JsonValue::str(&self.worker_incarnation),
            ),
            (
                "execution_allocation_id",
                JsonValue::str(&self.execution_allocation_id),
            ),
            (
                "service_generation",
                JsonValue::UInt(self.service_generation),
            ),
            (
                "deployment_generation",
                JsonValue::str(&self.deployment_generation),
            ),
            ("model_id", JsonValue::opt_str(self.model_id.as_deref())),
            ("executable_id", JsonValue::str(&self.executable_id)),
            ("backend_id", JsonValue::str(&self.backend_id)),
            ("physical_placement", self.physical_placement.to_json()),
            (
                "gpu_reservation_mib",
                JsonValue::opt_u64(self.gpu_reservation_mib),
            ),
            ("request_usage_units", self.request_usage_units.to_json()),
        ])
    }
}

/// Read-only readiness projection (Kiln #60 model).
/// By design, this struct exposes NO reserve or dispatch methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadOnlyReadinessProjection {
    pub observed_deployment_generation: String,
    pub observed_free_slots: usize,
    pub stale: bool,
    pub note: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthoritativeOutcome {
    Granted,
    DeniedLostRace,
    DeniedStaleObservation,
    DeniedGenerationReplacement,
    Waiting,
    Failed,
    UnknownAfterEffect,
}

impl AuthoritativeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::DeniedLostRace => "denied_lost_race",
            Self::DeniedStaleObservation => "denied_stale_observation",
            Self::DeniedGenerationReplacement => "denied_generation_replacement",
            Self::Waiting => "waiting",
            Self::Failed => "failed",
            Self::UnknownAfterEffect => "unknown_after_effect",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionVsAuthoritativeCase {
    pub case_id: String,
    pub projection_claimed_ready: bool,
    pub authoritative_outcome: AuthoritativeOutcome,
    pub silent_substitution_occurred: bool,
    pub reconciliation_note: String,
    pub cleanup_verified: bool,
}

impl ProjectionVsAuthoritativeCase {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            (
                "projection_claimed_ready",
                JsonValue::Bool(self.projection_claimed_ready),
            ),
            (
                "authoritative_outcome",
                JsonValue::str(self.authoritative_outcome.as_str()),
            ),
            (
                "silent_substitution_occurred",
                JsonValue::Bool(self.silent_substitution_occurred),
            ),
            (
                "reconciliation_note",
                JsonValue::str(&self.reconciliation_note),
            ),
            ("cleanup_verified", JsonValue::Bool(self.cleanup_verified)),
        ])
    }
}

/// Single-counted resident deployment accounting across N workers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedDeploymentAccounting {
    pub deployment_generation: String,
    pub resident_allocation_mib: u64,
    pub worker_execution_allocations_mib: BTreeMap<String, u64>,
    pub resident_counted_times: usize,
    pub total_unique_allocated_mib: u64,
}

pub fn compute_shared_deployment_accounting(
    deployment_generation: &str,
    resident_allocation_mib: u64,
    worker_allocs: &[(String, u64)],
) -> SharedDeploymentAccounting {
    let mut map: BTreeMap<String, u64> = BTreeMap::new();
    for (worker_id, mib) in worker_allocs {
        let entry = map.entry(worker_id.clone()).or_insert(0);
        *entry = entry.saturating_add(*mib);
    }
    let worker_sum = map.values().copied().fold(0u64, u64::saturating_add);
    SharedDeploymentAccounting {
        deployment_generation: deployment_generation.into(),
        resident_allocation_mib,
        worker_execution_allocations_mib: map,
        resident_counted_times: 1,
        total_unique_allocated_mib: resident_allocation_mib.saturating_add(worker_sum),
    }
}

// ---------------------------------------------------------------------------
// NVIDIA Multi-Harness Contract Comparison (Animus / NeMo Fabric / Relay)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessCapabilities {
    pub harness_id: String,
    pub contract_version: String,
    pub ordered_start_invoke_stop: bool,
    pub max_active_invocations: usize,
    pub optional_cancellation: bool,
    pub optional_concurrency: bool,
    pub optional_streaming: bool,
    pub optional_live_updates: bool,
    pub relay_hook_visibility: bool,
    pub gateway_visibility: bool,
    pub claims_control_enforcement_from_visibility: bool,
}

impl HarnessCapabilities {
    pub fn preflight(&self, require_cancellation: bool) -> Result<(), String> {
        if !self.ordered_start_invoke_stop || self.max_active_invocations == 0 {
            return Err(format!(
                "harness {} missing minimum ordered start/invoke/stop profile",
                self.harness_id
            ));
        }
        if self.claims_control_enforcement_from_visibility {
            return Err(format!(
                "harness {} conflates relay/gateway visibility with control enforcement",
                self.harness_id
            ));
        }
        if require_cancellation && !self.optional_cancellation {
            return Err(format!(
                "harness {} failed preflight: required cancellation capability absent before effects",
                self.harness_id
            ));
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("harness_id", JsonValue::str(&self.harness_id)),
            ("contract_version", JsonValue::str(&self.contract_version)),
            (
                "ordered_start_invoke_stop",
                JsonValue::Bool(self.ordered_start_invoke_stop),
            ),
            (
                "max_active_invocations",
                JsonValue::UInt(self.max_active_invocations as u64),
            ),
            (
                "optional_cancellation",
                JsonValue::Bool(self.optional_cancellation),
            ),
            (
                "optional_concurrency",
                JsonValue::Bool(self.optional_concurrency),
            ),
            (
                "optional_streaming",
                JsonValue::Bool(self.optional_streaming),
            ),
            (
                "optional_live_updates",
                JsonValue::Bool(self.optional_live_updates),
            ),
            (
                "relay_hook_visibility",
                JsonValue::Bool(self.relay_hook_visibility),
            ),
            (
                "gateway_visibility",
                JsonValue::Bool(self.gateway_visibility),
            ),
            (
                "claims_control_enforcement_from_visibility",
                JsonValue::Bool(self.claims_control_enforcement_from_visibility),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessFaultCase {
    pub case_id: String,
    pub harness_id: String,
    pub provider_run_id: String,
    pub attempt_id: String,
    pub generation: u64,
    pub cancellation_requested: bool,
    pub observed_termination: bool,
    pub confirmed_resource_release: bool,
    pub usage_tokens: EvidenceValue<u64>,
    pub outcome: String,
}

impl HarnessFaultCase {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("harness_id", JsonValue::str(&self.harness_id)),
            ("provider_run_id", JsonValue::str(&self.provider_run_id)),
            ("attempt_id", JsonValue::str(&self.attempt_id)),
            ("generation", JsonValue::UInt(self.generation)),
            (
                "cancellation_requested",
                JsonValue::Bool(self.cancellation_requested),
            ),
            (
                "observed_termination",
                JsonValue::Bool(self.observed_termination),
            ),
            (
                "confirmed_resource_release",
                JsonValue::Bool(self.confirmed_resource_release),
            ),
            ("usage_tokens", self.usage_tokens.to_json()),
            ("outcome", JsonValue::str(&self.outcome)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiHarnessComparison {
    pub harnesses: Vec<HarnessCapabilities>,
    pub preflight_rejection_verified: bool,
    pub control_mismatch_detected: bool,
    pub restricted_comparison_note: String,
    pub fault_cases: Vec<HarnessFaultCase>,
}

// ---------------------------------------------------------------------------
// Oxide Lockstep Read-Only Cross-Repository Cohort Drift Preflight
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoPinDeclaration {
    pub owner_repo: String,
    pub declared_source_rev: String,
    pub declared_lockfile_rev: String,
    pub declared_toolchain: String,
    pub declared_schema_rev: String,
    pub declared_artifact_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedRepoCheckout {
    pub owner_repo: String,
    pub observed_source_rev: Option<String>,
    pub observed_lockfile_rev: Option<String>,
    pub observed_toolchain: Option<String>,
    pub observed_schema_rev: Option<String>,
    pub observed_artifact_digest: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DriftStatus {
    Aligned,
    ManifestLockfileMismatch,
    ArtifactDigestMismatch,
    MissingEvidence,
    SourceOrSchemaMismatch,
}

impl DriftStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aligned => "aligned",
            Self::ManifestLockfileMismatch => "manifest_lockfile_mismatch",
            Self::ArtifactDigestMismatch => "artifact_digest_mismatch",
            Self::MissingEvidence => "missing_evidence",
            Self::SourceOrSchemaMismatch => "source_or_schema_mismatch",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftDiagnostic {
    pub owner_repo: String,
    pub status: DriftStatus,
    pub detail: String,
    pub revisions_mutated: bool,
}

impl DriftDiagnostic {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("owner_repo", JsonValue::str(&self.owner_repo)),
            ("status", JsonValue::str(self.status.as_str())),
            ("detail", JsonValue::str(&self.detail)),
            ("revisions_mutated", JsonValue::Bool(self.revisions_mutated)),
        ])
    }
}

/// Pure read-only Lockstep-style cohort drift report: never mutates revisions,
/// leaves missing checkouts/artifacts explicit, and states exact mismatch.
pub fn run_cohort_drift_preflight(
    declared: &[RepoPinDeclaration],
    observed: &[ObservedRepoCheckout],
) -> Vec<DriftDiagnostic> {
    let obs_map: BTreeMap<&str, &ObservedRepoCheckout> = observed
        .iter()
        .map(|o| (o.owner_repo.as_str(), o))
        .collect();
    let mut diagnostics = Vec::with_capacity(declared.len());
    for pin in declared {
        let Some(obs) = obs_map.get(pin.owner_repo.as_str()) else {
            diagnostics.push(DriftDiagnostic {
                owner_repo: pin.owner_repo.clone(),
                status: DriftStatus::MissingEvidence,
                detail: "checkout and artifact evidence absent; left explicit without repair"
                    .into(),
                revisions_mutated: false,
            });
            continue;
        };
        if obs.observed_source_rev.is_none()
            || obs.observed_lockfile_rev.is_none()
            || obs.observed_toolchain.is_none()
            || obs.observed_schema_rev.is_none()
            || obs.observed_artifact_digest.is_none()
        {
            diagnostics.push(DriftDiagnostic {
                owner_repo: pin.owner_repo.clone(),
                status: DriftStatus::MissingEvidence,
                detail: "missing source revision, lockfile revision, toolchain, schema revision, or built artifact digest"
                    .into(),
                revisions_mutated: false,
            });
            continue;
        }
        let src_rev = obs.observed_source_rev.as_deref().unwrap_or_default();
        let lock_rev = obs.observed_lockfile_rev.as_deref().unwrap_or_default();
        let digest = obs.observed_artifact_digest.as_deref().unwrap_or_default();
        let toolchain = obs.observed_toolchain.as_deref().unwrap_or_default();
        let schema = obs.observed_schema_rev.as_deref().unwrap_or_default();

        if pin.declared_source_rev != pin.declared_lockfile_rev || src_rev != lock_rev {
            diagnostics.push(DriftDiagnostic {
                owner_repo: pin.owner_repo.clone(),
                status: DriftStatus::ManifestLockfileMismatch,
                detail: format!(
                    "manifest pin ({}) diverges from lockfile revision ({lock_rev}); owner review required, choosing latest is not a repair",
                    pin.declared_source_rev
                ),
                revisions_mutated: false,
            });
        } else if src_rev != pin.declared_source_rev
            || toolchain != pin.declared_toolchain
            || schema != pin.declared_schema_rev
        {
            diagnostics.push(DriftDiagnostic {
                owner_repo: pin.owner_repo.clone(),
                status: DriftStatus::SourceOrSchemaMismatch,
                detail: format!(
                    "source/toolchain/schema mismatch for {} (observed src={src_rev}, schema={schema})",
                    pin.owner_repo
                ),
                revisions_mutated: false,
            });
        } else if digest != pin.declared_artifact_digest {
            diagnostics.push(DriftDiagnostic {
                owner_repo: pin.owner_repo.clone(),
                status: DriftStatus::ArtifactDigestMismatch,
                detail: format!(
                    "source revision matches ({src_rev}) but supplied artifact digest ({digest}) != declared ({})",
                    pin.declared_artifact_digest
                ),
                revisions_mutated: false,
            });
        } else {
            diagnostics.push(DriftDiagnostic {
                owner_repo: pin.owner_repo.clone(),
                status: DriftStatus::Aligned,
                detail: "pins match manifest; matching pins do not prove interface compatibility"
                    .into(),
                revisions_mutated: false,
            });
        }
    }
    diagnostics
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositionPilotReport {
    pub evidence_class: EvidenceClass,
    pub live_composition_status: EvidenceClass,
    pub pinned_owner_revisions: BTreeMap<String, String>,
    pub bindings: Vec<CompositionBinding>,
    pub shared_accounting: SharedDeploymentAccounting,
    pub no_model_control: CompositionBinding,
    pub hosted_api_control: CompositionBinding,
    pub projection_vs_authoritative: Vec<ProjectionVsAuthoritativeCase>,
    pub multi_harness: MultiHarnessComparison,
    pub drift_preflight: Vec<DriftDiagnostic>,
}

/// Execute the full Issue #2 bounded composition pilot, multi-harness contract
/// comparison, and read-only Lockstep drift preflight.
pub fn run_composition_pilot() -> Result<CompositionPilotReport, String> {
    let mut pinned_owner_revisions = BTreeMap::new();
    pinned_owner_revisions.insert(
        "kiln".into(),
        "40a0ffc5a6b23a24737f9bb02137f6268a58bedb".into(),
    );
    pinned_owner_revisions.insert(
        "lattice".into(),
        "c6da59566a896f432f8c3a8f419033364e376cf2".into(),
    );
    pinned_owner_revisions.insert(
        "aspen-molten".into(),
        "7c854d24d143ce788458e73e38500cfd31153896".into(),
    );
    pinned_owner_revisions.insert("animus-profile".into(), "animus#22-contract-v1".into());

    let bindings = vec![
        CompositionBinding {
            task_id: "task-0".into(),
            workflow_id: "wf-shared-0".into(),
            work_id: "work-0".into(),
            attempt_id: "attempt-0-1".into(),
            fence: 101,
            worker_incarnation: "cpu-worker-1#inc-1".into(),
            execution_allocation_id: "molten-exec-alloc-w1".into(),
            service_generation: 1,
            deployment_generation: "model-deploy-gen-7".into(),
            model_id: Some("pinned-model-v1".into()),
            executable_id: "lattice-cpu-worker-v1".into(),
            backend_id: "shared-serving-v1".into(),
            physical_placement: EvidenceValue::Unknown {
                reason: "contract fixture has no physical host placement".into(),
            },
            gpu_reservation_mib: None,
            request_usage_units: EvidenceValue::Measured(120),
        },
        CompositionBinding {
            task_id: "task-1".into(),
            workflow_id: "wf-shared-0".into(),
            work_id: "work-1".into(),
            attempt_id: "attempt-1-1".into(),
            fence: 102,
            worker_incarnation: "cpu-worker-2#inc-1".into(),
            execution_allocation_id: "molten-exec-alloc-w2".into(),
            service_generation: 1,
            deployment_generation: "model-deploy-gen-7".into(),
            model_id: Some("pinned-model-v1".into()),
            executable_id: "lattice-cpu-worker-v1".into(),
            backend_id: "shared-serving-v1".into(),
            physical_placement: EvidenceValue::Unknown {
                reason: "contract fixture has no physical host placement".into(),
            },
            gpu_reservation_mib: None,
            request_usage_units: EvidenceValue::Measured(135),
        },
    ];
    for b in &bindings {
        b.validate_no_secrets_or_handles()?;
    }

    let shared_accounting = compute_shared_deployment_accounting(
        "model-deploy-gen-7",
        16_384,
        &[
            ("cpu-worker-1#inc-1".into(), 2_048),
            ("cpu-worker-2#inc-1".into(), 2_048),
        ],
    );

    let no_model_control = CompositionBinding {
        task_id: "task-nomodel-ctrl".into(),
        workflow_id: "wf-control".into(),
        work_id: "work-ctrl-0".into(),
        attempt_id: "attempt-ctrl-0-1".into(),
        fence: 201,
        worker_incarnation: "cpu-worker-ctrl#inc-1".into(),
        execution_allocation_id: "molten-exec-alloc-ctrl".into(),
        service_generation: 0,
        deployment_generation: "none".into(),
        model_id: None,
        executable_id: "lattice-cpu-worker-v1".into(),
        backend_id: "no-model-control".into(),
        physical_placement: EvidenceValue::Unknown {
            reason: "owner does not supply physical placement in contract fixture".into(),
        },
        gpu_reservation_mib: None,
        request_usage_units: EvidenceValue::Measured(10),
    };
    no_model_control.validate_no_secrets_or_handles()?;

    let hosted_api_control = CompositionBinding {
        task_id: "task-hosted-ctrl".into(),
        workflow_id: "wf-control".into(),
        work_id: "work-ctrl-1".into(),
        attempt_id: "attempt-ctrl-1-1".into(),
        fence: 202,
        worker_incarnation: "cpu-worker-ctrl#inc-2".into(),
        execution_allocation_id: "molten-exec-alloc-hosted".into(),
        service_generation: 1,
        deployment_generation: "hosted-external-unowned".into(),
        model_id: Some("hosted-api-pin-v1".into()),
        executable_id: "lattice-cpu-worker-v1".into(),
        backend_id: "hosted-api-control".into(),
        physical_placement: EvidenceValue::Unknown {
            reason: "hosted API provider does not expose physical host placement".into(),
        },
        gpu_reservation_mib: None, // Never fabricate GPU reservations for hosted API!
        request_usage_units: EvidenceValue::Unknown {
            reason: "hosted API usage omitted in control".into(),
        },
    };
    hosted_api_control.validate_no_secrets_or_handles()?;

    let projection_vs_authoritative = vec![
        ProjectionVsAuthoritativeCase {
            case_id: "lost-race-two-workers-one-slot".into(),
            projection_claimed_ready: true,
            authoritative_outcome: AuthoritativeOutcome::DeniedLostRace,
            silent_substitution_occurred: false,
            reconciliation_note: "two workers read 1 free slot via read-only projection; authoritative Aspen/Molten reservation granted worker-1 and denied worker-2".into(),
            cleanup_verified: true,
        },
        ProjectionVsAuthoritativeCase {
            case_id: "stale-readiness-observation".into(),
            projection_claimed_ready: true,
            authoritative_outcome: AuthoritativeOutcome::DeniedStaleObservation,
            silent_substitution_occurred: false,
            reconciliation_note: "projection lagged actual capacity; authoritative owner rejected dispatch".into(),
            cleanup_verified: true,
        },
        ProjectionVsAuthoritativeCase {
            case_id: "deployment-generation-replacement".into(),
            projection_claimed_ready: true,
            authoritative_outcome: AuthoritativeOutcome::DeniedGenerationReplacement,
            silent_substitution_occurred: false,
            reconciliation_note: "deployment rotated gen-7 -> gen-8; binding refused silent substitution of model, executable, backend, or attempt".into(),
            cleanup_verified: true,
        },
        ProjectionVsAuthoritativeCase {
            case_id: "unknown-after-effect-reconciled".into(),
            projection_claimed_ready: true,
            authoritative_outcome: AuthoritativeOutcome::UnknownAfterEffect,
            silent_substitution_occurred: false,
            reconciliation_note: "effect acknowledgement lost; retained as unknown_after_effect until owner reconciliation completes before any retry".into(),
            cleanup_verified: false,
        },
    ];

    let harness_a = HarnessCapabilities {
        harness_id: "harness-alpha-contract-v1".into(),
        contract_version: "animus-nemo-fabric-adapter-v1".into(),
        ordered_start_invoke_stop: true,
        max_active_invocations: 1,
        optional_cancellation: true,
        optional_concurrency: false,
        optional_streaming: false,
        optional_live_updates: false,
        relay_hook_visibility: true,
        gateway_visibility: true,
        claims_control_enforcement_from_visibility: false,
    };
    let harness_b = HarnessCapabilities {
        harness_id: "harness-beta-minimal-v1".into(),
        contract_version: "animus-nemo-fabric-adapter-v1".into(),
        ordered_start_invoke_stop: true,
        max_active_invocations: 1,
        optional_cancellation: false,
        optional_concurrency: false,
        optional_streaming: false,
        optional_live_updates: false,
        relay_hook_visibility: true,
        gateway_visibility: false,
        claims_control_enforcement_from_visibility: false,
    };
    harness_a.preflight(false)?;
    harness_b.preflight(false)?;
    let preflight_rejection_verified = harness_b.preflight(true).is_err();
    let control_mismatch_detected =
        harness_a.optional_cancellation != harness_b.optional_cancellation;

    let fault_cases = vec![
        HarnessFaultCase {
            case_id: "timeout".into(),
            harness_id: harness_a.harness_id.clone(),
            provider_run_id: "prun-1".into(),
            attempt_id: "att-1".into(),
            generation: 1,
            cancellation_requested: true,
            observed_termination: true,
            confirmed_resource_release: false,
            usage_tokens: EvidenceValue::Unknown {
                reason: "timeout interrupted usage reporting".into(),
            },
            outcome: "timed_out_release_pending".into(),
        },
        HarnessFaultCase {
            case_id: "failed-startup".into(),
            harness_id: harness_b.harness_id.clone(),
            provider_run_id: "prun-2".into(),
            attempt_id: "att-2".into(),
            generation: 1,
            cancellation_requested: false,
            observed_termination: true,
            confirmed_resource_release: true,
            usage_tokens: EvidenceValue::Measured(0),
            outcome: "failed_before_invoke".into(),
        },
        HarnessFaultCase {
            case_id: "tool-mcp-startup-failure".into(),
            harness_id: harness_a.harness_id.clone(),
            provider_run_id: "prun-3".into(),
            attempt_id: "att-3".into(),
            generation: 1,
            cancellation_requested: false,
            observed_termination: true,
            confirmed_resource_release: true,
            usage_tokens: EvidenceValue::Unknown {
                reason: "MCP server failed startup before token emission".into(),
            },
            outcome: "failed_tool_mcp_startup".into(),
        },
        HarnessFaultCase {
            case_id: "resumed-session-identity".into(),
            harness_id: harness_a.harness_id.clone(),
            provider_run_id: "prun-4-resumed".into(),
            attempt_id: "att-4-2".into(),
            generation: 2,
            cancellation_requested: false,
            observed_termination: true,
            confirmed_resource_release: true,
            usage_tokens: EvidenceValue::Measured(640),
            outcome: "completed_with_new_generation_preserved".into(),
        },
        HarnessFaultCase {
            case_id: "late-completion".into(),
            harness_id: harness_a.harness_id.clone(),
            provider_run_id: "prun-5".into(),
            attempt_id: "att-5".into(),
            generation: 1,
            cancellation_requested: true,
            observed_termination: false,
            confirmed_resource_release: false,
            usage_tokens: EvidenceValue::Measured(512),
            outcome: "late_completion_after_cancel_request_not_double_counted".into(),
        },
        HarnessFaultCase {
            case_id: "incomplete-usage".into(),
            harness_id: harness_b.harness_id.clone(),
            provider_run_id: "prun-6".into(),
            attempt_id: "att-6".into(),
            generation: 1,
            cancellation_requested: false,
            observed_termination: true,
            confirmed_resource_release: true,
            usage_tokens: EvidenceValue::Unknown {
                reason: "provider omitted completion token count".into(),
            },
            outcome: "completed_usage_unknown".into(),
        },
        HarnessFaultCase {
            case_id: "cleanup-failure".into(),
            harness_id: harness_a.harness_id.clone(),
            provider_run_id: "prun-7".into(),
            attempt_id: "att-7".into(),
            generation: 1,
            cancellation_requested: true,
            observed_termination: true,
            confirmed_resource_release: false,
            usage_tokens: EvidenceValue::Measured(256),
            outcome: "cleanup_failed_resource_release_unconfirmed".into(),
        },
    ];

    let declared_pins = vec![
        RepoPinDeclaration {
            owner_repo: "OnixResearch/kiln".into(),
            declared_source_rev: "40a0ffc5a6b23a24737f9bb02137f6268a58bedb".into(),
            declared_lockfile_rev: "40a0ffc5a6b23a24737f9bb02137f6268a58bedb".into(),
            declared_toolchain: "rustc-1.85.1".into(),
            declared_schema_rev: "kiln-schema-v1".into(),
            declared_artifact_digest:
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        },
        RepoPinDeclaration {
            owner_repo: "OnixResearch/lattice-manifest-drift-ctrl".into(),
            declared_source_rev: "new-rev-without-lock-update".into(),
            declared_lockfile_rev: "c6da59566a896f432f8c3a8f419033364e376cf2".into(),
            declared_toolchain: "rustc-1.85.1".into(),
            declared_schema_rev: "lattice-schema-v1".into(),
            declared_artifact_digest:
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        },
        RepoPinDeclaration {
            owner_repo: "brittonr/aspen-digest-drift-ctrl".into(),
            declared_source_rev: "7c854d24d143ce788458e73e38500cfd31153896".into(),
            declared_lockfile_rev: "7c854d24d143ce788458e73e38500cfd31153896".into(),
            declared_toolchain: "rustc-1.85.1".into(),
            declared_schema_rev: "molten-schema-v1".into(),
            declared_artifact_digest:
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
        },
        RepoPinDeclaration {
            owner_repo: "OnixResearch/inference-lab-missing-ctrl".into(),
            declared_source_rev: "unpinned-missing-checkout".into(),
            declared_lockfile_rev: "unpinned-missing-checkout".into(),
            declared_toolchain: "rustc-1.85.1".into(),
            declared_schema_rev: "inference-schema-v1".into(),
            declared_artifact_digest:
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
        },
    ];
    let observed_checkouts = vec![
        ObservedRepoCheckout {
            owner_repo: "OnixResearch/kiln".into(),
            observed_source_rev: Some("40a0ffc5a6b23a24737f9bb02137f6268a58bedb".into()),
            observed_lockfile_rev: Some("40a0ffc5a6b23a24737f9bb02137f6268a58bedb".into()),
            observed_toolchain: Some("rustc-1.85.1".into()),
            observed_schema_rev: Some("kiln-schema-v1".into()),
            observed_artifact_digest: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ),
        },
        ObservedRepoCheckout {
            owner_repo: "OnixResearch/lattice-manifest-drift-ctrl".into(),
            observed_source_rev: Some("new-rev-without-lock-update".into()),
            observed_lockfile_rev: Some("c6da59566a896f432f8c3a8f419033364e376cf2".into()),
            observed_toolchain: Some("rustc-1.85.1".into()),
            observed_schema_rev: Some("lattice-schema-v1".into()),
            observed_artifact_digest: Some(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            ),
        },
        ObservedRepoCheckout {
            owner_repo: "brittonr/aspen-digest-drift-ctrl".into(),
            observed_source_rev: Some("7c854d24d143ce788458e73e38500cfd31153896".into()),
            observed_lockfile_rev: Some("7c854d24d143ce788458e73e38500cfd31153896".into()),
            observed_toolchain: Some("rustc-1.85.1".into()),
            observed_schema_rev: Some("molten-schema-v1".into()),
            observed_artifact_digest: Some(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
            ),
        },
    ];
    let drift_preflight = run_cohort_drift_preflight(&declared_pins, &observed_checkouts);

    // Sanity check unique worker execution allocations
    let unique_allocs: BTreeSet<&str> = bindings
        .iter()
        .map(|b| b.execution_allocation_id.as_str())
        .collect();
    if unique_allocs.len() != bindings.len() {
        return Err("workers must retain distinct execution allocation identities".into());
    }

    Ok(CompositionPilotReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        live_composition_status: EvidenceClass::UnavailableExternalRuntime,
        pinned_owner_revisions,
        bindings,
        shared_accounting,
        no_model_control,
        hosted_api_control,
        projection_vs_authoritative,
        multi_harness: MultiHarnessComparison {
            harnesses: vec![harness_a, harness_b],
            preflight_rejection_verified,
            control_mismatch_detected,
            restricted_comparison_note: "harness-beta lacks optional cancellation; comparison restricted to minimum Start->Invoke->Stop baseline without silently relaxing task controls".into(),
            fault_cases,
        },
        drift_preflight,
    })
}

impl CompositionPilotReport {
    pub fn to_json(&self) -> JsonValue {
        let mut revs = BTreeMap::new();
        for (k, v) in &self.pinned_owner_revisions {
            revs.insert(k.clone(), JsonValue::str(v));
        }
        let mut worker_allocs = BTreeMap::new();
        for (k, v) in &self.shared_accounting.worker_execution_allocations_mib {
            worker_allocs.insert(k.clone(), JsonValue::UInt(*v));
        }
        JsonValue::object([
            (
                "schema",
                JsonValue::str("systems-lab.issue2.composition.v1"),
            ),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "live_composition_status",
                JsonValue::str(self.live_composition_status.as_str()),
            ),
            ("pinned_owner_revisions", JsonValue::Object(revs)),
            (
                "bindings",
                JsonValue::Array(
                    self.bindings
                        .iter()
                        .map(CompositionBinding::to_json)
                        .collect(),
                ),
            ),
            (
                "shared_deployment_accounting",
                JsonValue::object([
                    (
                        "deployment_generation",
                        JsonValue::str(&self.shared_accounting.deployment_generation),
                    ),
                    (
                        "resident_allocation_mib",
                        JsonValue::UInt(self.shared_accounting.resident_allocation_mib),
                    ),
                    (
                        "resident_counted_times",
                        JsonValue::UInt(self.shared_accounting.resident_counted_times as u64),
                    ),
                    (
                        "worker_execution_allocations_mib",
                        JsonValue::Object(worker_allocs),
                    ),
                    (
                        "total_unique_allocated_mib",
                        JsonValue::UInt(self.shared_accounting.total_unique_allocated_mib),
                    ),
                ]),
            ),
            ("no_model_control", self.no_model_control.to_json()),
            ("hosted_api_control", self.hosted_api_control.to_json()),
            (
                "projection_vs_authoritative",
                JsonValue::Array(
                    self.projection_vs_authoritative
                        .iter()
                        .map(ProjectionVsAuthoritativeCase::to_json)
                        .collect(),
                ),
            ),
            (
                "multi_harness_comparison",
                JsonValue::object([
                    (
                        "harnesses",
                        JsonValue::Array(
                            self.multi_harness
                                .harnesses
                                .iter()
                                .map(HarnessCapabilities::to_json)
                                .collect(),
                        ),
                    ),
                    (
                        "preflight_rejection_verified",
                        JsonValue::Bool(self.multi_harness.preflight_rejection_verified),
                    ),
                    (
                        "control_mismatch_detected",
                        JsonValue::Bool(self.multi_harness.control_mismatch_detected),
                    ),
                    (
                        "restricted_comparison_note",
                        JsonValue::str(&self.multi_harness.restricted_comparison_note),
                    ),
                    (
                        "fault_cases",
                        JsonValue::Array(
                            self.multi_harness
                                .fault_cases
                                .iter()
                                .map(HarnessFaultCase::to_json)
                                .collect(),
                        ),
                    ),
                ]),
            ),
            (
                "cohort_drift_preflight",
                JsonValue::Array(
                    self.drift_preflight
                        .iter()
                        .map(DriftDiagnostic::to_json)
                        .collect(),
                ),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #2: Bounded Owner Composition, Multi-Harness & Drift Preflight Report\n\n\
             - **Fixture evidence class**: `bounded_contract_harness`\n\
             - **Live composition status**: `unavailable_external_runtime` (deterministic contract conformance only)\n\
             - **Shared model residency**: counted ONCE (`16384 MiB` + `2048 MiB` + `2048 MiB` = `20480 MiB`)\n\
             - **No-model & hosted-API controls**: `gpu_reservation_mib: null`, `physical_placement: unknown`\n\n\
             ## Read-only projection vs authoritative owner outcomes\n\n\
             | Case | Projection ready | Authoritative outcome | Silent substitution |\n\
             | --- | --- | --- | --- |\n",
        );
        for c in &self.projection_vs_authoritative {
            out.push_str(&format!(
                "| `{}` | {} | `{}` | {} |\n",
                c.case_id,
                c.projection_claimed_ready,
                c.authoritative_outcome.as_str(),
                c.silent_substitution_occurred
            ));
        }
        out.push_str("\n## Lockstep cross-repository cohort drift preflight (read-only)\n\n");
        out.push_str(
            "| Owner repo | Status | Revisions mutated | Detail |\n| --- | --- | --- | --- |\n",
        );
        for d in &self.drift_preflight {
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {} |\n",
                d.owner_repo,
                d.status.as_str(),
                d.revisions_mutated,
                d.detail
            ));
        }
        out
    }
}
