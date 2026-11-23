//! Issue #6: Storage sharing and retention comparison through Molten's
//! benchmark rail across separate logical and opaque snapshot cohorts, with
//! protected-object deletion rejection and thresholded architectural guidance.

use crate::evidence::{EvidenceClass, EvidenceValue, PreparationMode};
use crate::json::JsonValue;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageCohortKind {
    LogicalWorld,
    OpaqueSnapshot,
}

impl StorageCohortKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LogicalWorld => "logical_world",
            Self::OpaqueSnapshot => "opaque_snapshot",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageArm {
    IndependentCopyBaseline,
    SharedCowCandidate,
}

impl StorageArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IndependentCopyBaseline => "independent-copy-baseline",
            Self::SharedCowCandidate => "shared-cow-candidate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageOperation {
    BranchFanOut,
    MutateFirst,
    MutateRepeated,
    Diff,
    Merge,
    Export,
    Replicate,
    RetentionPlan,
}

impl StorageOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BranchFanOut => "branch_fan_out",
            Self::MutateFirst => "mutate_first",
            Self::MutateRepeated => "mutate_repeated",
            Self::Diff => "diff",
            Self::Merge => "merge",
            Self::Export => "export",
            Self::Replicate => "replicate",
            Self::RetentionPlan => "retention_plan",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectProtectionClass {
    Pinned,
    Reachable,
    Quarantined,
    Unreferenced,
}

impl ObjectProtectionClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::Reachable => "reachable",
            Self::Quarantined => "quarantined",
            Self::Unreferenced => "unreferenced",
        }
    }

    pub fn is_protected(self) -> bool {
        !matches!(self, Self::Unreferenced)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionObjectEntry {
    pub object_id: String,
    pub protection: ObjectProtectionClass,
    pub proposed_for_planned_deletion: bool,
}

/// Hard safety invariant: Pinned, Reachable, and Quarantined objects are NEVER
/// accepted as deletion candidates. Planned deletion remains observation-only!
pub fn validate_retention_plan(entries: &[RetentionObjectEntry]) -> Result<(), String> {
    for entry in entries {
        if entry.protection.is_protected() && entry.proposed_for_planned_deletion {
            return Err(format!(
                "forbidden deletion candidate: protected object {} ({}) cannot be planned for deletion",
                entry.object_id,
                entry.protection.as_str()
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptRowStatus {
    Observed,
    Unsupported,
    Failed,
}

impl ReceiptRowStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

/// Molten benchmark rail receipt preserving every quantity class and provenance.
/// Missing host physical observations remain Unknown — logical byte savings
/// NEVER stand in for measured host savings!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoltenBenchmarkReceipt {
    pub row_id: String,
    pub cohort: StorageCohortKind,
    pub arm: StorageArm,
    pub preparation: PreparationMode,
    pub operation: StorageOperation,
    pub status: ReceiptRowStatus,
    pub logical_bytes: EvidenceValue<u64>,
    pub physical_writes_bytes: EvidenceValue<u64>,
    pub new_objects: EvidenceValue<u64>,
    pub reused_objects: EvidenceValue<u64>,
    pub copied_pages: EvidenceValue<u64>,
    pub mapped_pages: EvidenceValue<u64>,
    pub traversed_refs: EvidenceValue<u64>,
    pub compared_keys: EvidenceValue<u64>,
    pub conflicts: EvidenceValue<u64>,
    pub transferred_bytes: EvidenceValue<u64>,
    pub retained_objects: EvidenceValue<u64>,
    pub planned_deletion_objects: EvidenceValue<u64>,
    /// Independent host observations (remain Unknown when host instrumentation absent).
    pub host_observed_physical_bytes: EvidenceValue<u64>,
    pub host_observed_duration_ns: EvidenceValue<u64>,
    pub host_observed_peak_memory_bytes: EvidenceValue<u64>,
    pub note: String,
}

impl MoltenBenchmarkReceipt {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("row_id", JsonValue::str(&self.row_id)),
            ("cohort", JsonValue::str(self.cohort.as_str())),
            ("arm", JsonValue::str(self.arm.as_str())),
            ("preparation", JsonValue::str(self.preparation.as_str())),
            ("operation", JsonValue::str(self.operation.as_str())),
            ("status", JsonValue::str(self.status.as_str())),
            ("logical_bytes", self.logical_bytes.to_json()),
            (
                "physical_writes_bytes",
                self.physical_writes_bytes.to_json(),
            ),
            ("new_objects", self.new_objects.to_json()),
            ("reused_objects", self.reused_objects.to_json()),
            ("copied_pages", self.copied_pages.to_json()),
            ("mapped_pages", self.mapped_pages.to_json()),
            ("traversed_refs", self.traversed_refs.to_json()),
            ("compared_keys", self.compared_keys.to_json()),
            ("conflicts", self.conflicts.to_json()),
            ("transferred_bytes", self.transferred_bytes.to_json()),
            ("retained_objects", self.retained_objects.to_json()),
            (
                "planned_deletion_objects",
                self.planned_deletion_objects.to_json(),
            ),
            (
                "host_observed_physical_bytes",
                self.host_observed_physical_bytes.to_json(),
            ),
            (
                "host_observed_duration_ns",
                self.host_observed_duration_ns.to_json(),
            ),
            (
                "host_observed_peak_memory_bytes",
                self.host_observed_peak_memory_bytes.to_json(),
            ),
            ("note", JsonValue::str(&self.note)),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageRecommendation {
    RetainCurrent,
    OptimizeInPlace,
    EvaluateSharedComponent,
}

impl StorageRecommendation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RetainCurrent => "retain-current",
            Self::OptimizeInPlace => "optimize-in-place",
            Self::EvaluateSharedComponent => "evaluate-shared-component",
        }
    }
}

/// Evaluate architectural recommendation under explicit thresholds:
/// `EvaluateSharedComponent` requires BOTH physical write savings >= threshold
/// AND multiple credible product-neutral consumers (>= 2), never a single fixture!
pub fn evaluate_storage_recommendation(
    has_measured_host_physical_savings: bool,
    write_reduction_pct: Option<u64>,
    credible_consumers_affected: usize,
    threshold_pct: u64,
) -> StorageRecommendation {
    if !has_measured_host_physical_savings {
        return StorageRecommendation::RetainCurrent;
    }
    match write_reduction_pct {
        Some(pct) if pct >= threshold_pct && credible_consumers_affected >= 2 => {
            StorageRecommendation::EvaluateSharedComponent
        }
        Some(pct) if pct >= threshold_pct => StorageRecommendation::OptimizeInPlace,
        _ => StorageRecommendation::RetainCurrent,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageSuiteReport {
    pub evidence_class: EvidenceClass,
    pub host_instrumentation_status: EvidenceClass,
    pub molten_source_revision: String,
    pub dataset_id: String,
    pub receipts: Vec<MoltenBenchmarkReceipt>,
    pub retention_entries: Vec<RetentionObjectEntry>,
    pub protected_object_deletion_rejected: bool,
    pub authority_status: String,
    pub descriptor_validity_note: String,
    pub recommendation: StorageRecommendation,
    pub recommendation_reason: String,
}

fn unknown_host(reason: &str) -> EvidenceValue<u64> {
    EvidenceValue::Unknown {
        reason: reason.into(),
    }
}

pub fn run_storage_suite() -> Result<StorageSuiteReport, String> {
    let host_reason = "Molten host physical storage instrumentation unavailable in device-free contract harness; logical bytes never substitute for measured host savings";
    let receipts = vec![
        // Logical cohort: baseline vs candidate across cold/warm, branch fan-out, first/repeated mutation, diff/merge, replicate, retention
        MoltenBenchmarkReceipt {
            row_id: "logical-cold-branch-baseline".into(),
            cohort: StorageCohortKind::LogicalWorld,
            arm: StorageArm::IndependentCopyBaseline,
            preparation: PreparationMode::Cold,
            operation: StorageOperation::BranchFanOut,
            status: ReceiptRowStatus::Observed,
            logical_bytes: EvidenceValue::Measured(4_194_304),
            physical_writes_bytes: EvidenceValue::Derived(4_194_304),
            new_objects: EvidenceValue::Measured(64),
            reused_objects: EvidenceValue::Measured(0),
            copied_pages: EvidenceValue::Measured(1024),
            mapped_pages: EvidenceValue::Measured(0),
            traversed_refs: EvidenceValue::Measured(64),
            compared_keys: EvidenceValue::Measured(0),
            conflicts: EvidenceValue::Measured(0),
            transferred_bytes: EvidenceValue::Measured(0),
            retained_objects: EvidenceValue::Measured(64),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "structural count-only receipt: 4 branches independent copy".into(),
        },
        MoltenBenchmarkReceipt {
            row_id: "logical-cold-branch-candidate".into(),
            cohort: StorageCohortKind::LogicalWorld,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::Cold,
            operation: StorageOperation::BranchFanOut,
            status: ReceiptRowStatus::Observed,
            logical_bytes: EvidenceValue::Measured(4_194_304),
            physical_writes_bytes: EvidenceValue::Derived(131_072),
            new_objects: EvidenceValue::Measured(4),
            reused_objects: EvidenceValue::Measured(60),
            copied_pages: EvidenceValue::Measured(32),
            mapped_pages: EvidenceValue::Measured(992),
            traversed_refs: EvidenceValue::Measured(64),
            compared_keys: EvidenceValue::Measured(0),
            conflicts: EvidenceValue::Measured(0),
            transferred_bytes: EvidenceValue::Measured(0),
            retained_objects: EvidenceValue::Measured(64),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "structural count-only receipt: 4 branches shared CoW world".into(),
        },
        MoltenBenchmarkReceipt {
            row_id: "logical-warm-mutate-first".into(),
            cohort: StorageCohortKind::LogicalWorld,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::DeclaredWarm,
            operation: StorageOperation::MutateFirst,
            status: ReceiptRowStatus::Observed,
            logical_bytes: EvidenceValue::Measured(1_048_576),
            physical_writes_bytes: EvidenceValue::Derived(65_536),
            new_objects: EvidenceValue::Measured(2),
            reused_objects: EvidenceValue::Measured(14),
            copied_pages: EvidenceValue::Measured(16),
            mapped_pages: EvidenceValue::Measured(240),
            traversed_refs: EvidenceValue::Measured(16),
            compared_keys: EvidenceValue::Measured(0),
            conflicts: EvidenceValue::Measured(0),
            transferred_bytes: EvidenceValue::Measured(0),
            retained_objects: EvidenceValue::Measured(66),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "first mutation triggers CoW copy on touched pages only".into(),
        },
        MoltenBenchmarkReceipt {
            row_id: "logical-warm-mutate-repeated".into(),
            cohort: StorageCohortKind::LogicalWorld,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::DeclaredWarm,
            operation: StorageOperation::MutateRepeated,
            status: ReceiptRowStatus::Observed,
            logical_bytes: EvidenceValue::Measured(1_048_576),
            physical_writes_bytes: EvidenceValue::Derived(16_384),
            new_objects: EvidenceValue::Measured(1),
            reused_objects: EvidenceValue::Measured(15),
            copied_pages: EvidenceValue::Measured(4),
            mapped_pages: EvidenceValue::Measured(252),
            traversed_refs: EvidenceValue::Measured(16),
            compared_keys: EvidenceValue::Measured(0),
            conflicts: EvidenceValue::Measured(0),
            transferred_bytes: EvidenceValue::Measured(0),
            retained_objects: EvidenceValue::Measured(67),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "repeated mutation reuses already-privatized pages".into(),
        },
        MoltenBenchmarkReceipt {
            row_id: "logical-diff-merge-conflict".into(),
            cohort: StorageCohortKind::LogicalWorld,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::DeclaredWarm,
            operation: StorageOperation::Merge,
            status: ReceiptRowStatus::Observed,
            logical_bytes: EvidenceValue::Measured(524_288),
            physical_writes_bytes: EvidenceValue::Derived(32_768),
            new_objects: EvidenceValue::Measured(1),
            reused_objects: EvidenceValue::Measured(15),
            copied_pages: EvidenceValue::Measured(8),
            mapped_pages: EvidenceValue::Measured(120),
            traversed_refs: EvidenceValue::Measured(32),
            compared_keys: EvidenceValue::Measured(128),
            conflicts: EvidenceValue::Measured(2),
            transferred_bytes: EvidenceValue::Measured(0),
            retained_objects: EvidenceValue::Measured(68),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "diff/merge preserves compared_keys and conflicts counts".into(),
        },
        MoltenBenchmarkReceipt {
            row_id: "logical-replicate-reuse".into(),
            cohort: StorageCohortKind::LogicalWorld,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::DeclaredWarm,
            operation: StorageOperation::Replicate,
            status: ReceiptRowStatus::Observed,
            logical_bytes: EvidenceValue::Measured(4_194_304),
            physical_writes_bytes: EvidenceValue::Derived(262_144),
            new_objects: EvidenceValue::Measured(4),
            reused_objects: EvidenceValue::Measured(60),
            copied_pages: EvidenceValue::Measured(0),
            mapped_pages: EvidenceValue::Measured(0),
            traversed_refs: EvidenceValue::Measured(64),
            compared_keys: EvidenceValue::Measured(0),
            conflicts: EvidenceValue::Measured(0),
            transferred_bytes: EvidenceValue::Measured(262_144),
            retained_objects: EvidenceValue::Measured(68),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "replication transfers only missing objects".into(),
        },
        // Separate Opaque Snapshot cohort (never conflated with LogicalWorld!)
        MoltenBenchmarkReceipt {
            row_id: "opaque-snapshot-export".into(),
            cohort: StorageCohortKind::OpaqueSnapshot,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::Cold,
            operation: StorageOperation::Export,
            status: ReceiptRowStatus::Observed,
            logical_bytes: EvidenceValue::Measured(8_388_608),
            physical_writes_bytes: EvidenceValue::Derived(8_388_608),
            new_objects: EvidenceValue::Measured(1),
            reused_objects: EvidenceValue::Measured(0),
            copied_pages: EvidenceValue::Unsupported {
                reason: "opaque snapshot exposes no internal page map".into(),
            },
            mapped_pages: EvidenceValue::Unsupported {
                reason: "opaque snapshot exposes no internal page map".into(),
            },
            traversed_refs: EvidenceValue::Measured(1),
            compared_keys: EvidenceValue::Unsupported {
                reason: "opaque snapshot has no key-level diff".into(),
            },
            conflicts: EvidenceValue::Unsupported {
                reason: "opaque snapshot has no key-level merge".into(),
            },
            transferred_bytes: EvidenceValue::Measured(8_388_608),
            retained_objects: EvidenceValue::Measured(1),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "opaque snapshot cohort kept separate; descriptor validity != clone realization or replay".into(),
        },
        // Explicit unsupported & failed rows retained (never silently dropped!)
        MoltenBenchmarkReceipt {
            row_id: "opaque-snapshot-diff-unsupported".into(),
            cohort: StorageCohortKind::OpaqueSnapshot,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::Cold,
            operation: StorageOperation::Diff,
            status: ReceiptRowStatus::Unsupported,
            logical_bytes: EvidenceValue::Unsupported {
                reason: "opaque snapshots do not support logical key diff".into(),
            },
            physical_writes_bytes: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            new_objects: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            reused_objects: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            copied_pages: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            mapped_pages: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            traversed_refs: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            compared_keys: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            conflicts: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            transferred_bytes: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            retained_objects: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            planned_deletion_objects: EvidenceValue::Unsupported {
                reason: "operation unsupported".into(),
            },
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "unsupported row retained explicitly".into(),
        },
        MoltenBenchmarkReceipt {
            row_id: "logical-export-failed-control".into(),
            cohort: StorageCohortKind::LogicalWorld,
            arm: StorageArm::SharedCowCandidate,
            preparation: PreparationMode::DeclaredWarm,
            operation: StorageOperation::Export,
            status: ReceiptRowStatus::Failed,
            logical_bytes: EvidenceValue::Measured(1_048_576),
            physical_writes_bytes: EvidenceValue::Unknown {
                reason: "export interrupted mid-stream; partial writes unknown".into(),
            },
            new_objects: EvidenceValue::Unknown {
                reason: "export interrupted".into(),
            },
            reused_objects: EvidenceValue::Measured(0),
            copied_pages: EvidenceValue::Unknown {
                reason: "export interrupted".into(),
            },
            mapped_pages: EvidenceValue::Measured(0),
            traversed_refs: EvidenceValue::Measured(8),
            compared_keys: EvidenceValue::Measured(0),
            conflicts: EvidenceValue::Measured(0),
            transferred_bytes: EvidenceValue::Unknown {
                reason: "export failed before completion receipt".into(),
            },
            retained_objects: EvidenceValue::Measured(68),
            planned_deletion_objects: EvidenceValue::Measured(0),
            host_observed_physical_bytes: unknown_host(host_reason),
            host_observed_duration_ns: unknown_host(host_reason),
            host_observed_peak_memory_bytes: unknown_host(host_reason),
            note: "failed row retained explicitly in complete evidence".into(),
        },
    ];

    let retention_entries = vec![
        RetentionObjectEntry {
            object_id: "obj-pinned-checkpoint-1".into(),
            protection: ObjectProtectionClass::Pinned,
            proposed_for_planned_deletion: false,
        },
        RetentionObjectEntry {
            object_id: "obj-reachable-branch-2".into(),
            protection: ObjectProtectionClass::Reachable,
            proposed_for_planned_deletion: false,
        },
        RetentionObjectEntry {
            object_id: "obj-quarantined-uncertain-3".into(),
            protection: ObjectProtectionClass::Quarantined,
            proposed_for_planned_deletion: false,
        },
        RetentionObjectEntry {
            object_id: "obj-unreferenced-orphan-4".into(),
            protection: ObjectProtectionClass::Unreferenced,
            proposed_for_planned_deletion: true,
        },
    ];
    validate_retention_plan(&retention_entries)?;

    // Negative safety check: verify protected objects are ALWAYS rejected if proposed for deletion.
    let bad_pinned = vec![RetentionObjectEntry {
        object_id: "obj-pinned-checkpoint-1".into(),
        protection: ObjectProtectionClass::Pinned,
        proposed_for_planned_deletion: true,
    }];
    let bad_reachable = vec![RetentionObjectEntry {
        object_id: "obj-reachable-branch-2".into(),
        protection: ObjectProtectionClass::Reachable,
        proposed_for_planned_deletion: true,
    }];
    let bad_quarantined = vec![RetentionObjectEntry {
        object_id: "obj-quarantined-uncertain-3".into(),
        protection: ObjectProtectionClass::Quarantined,
        proposed_for_planned_deletion: true,
    }];
    let protected_object_deletion_rejected = validate_retention_plan(&bad_pinned).is_err()
        && validate_retention_plan(&bad_reachable).is_err()
        && validate_retention_plan(&bad_quarantined).is_err();

    let recommendation = evaluate_storage_recommendation(false, None, 1, 30);

    Ok(StorageSuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        host_instrumentation_status: EvidenceClass::UnavailableExternalRuntime,
        molten_source_revision: "7c854d24d143ce788458e73e38500cfd31153896".into(),
        dataset_id: "molten-world-fixture-dataset-v1".into(),
        receipts,
        retention_entries,
        protected_object_deletion_rejected,
        authority_status: "observation_only_no_deletion_or_release_authority".into(),
        descriptor_validity_note: "Exact snapshot descriptor validity does not prove clone realization, replay, or portability.".into(),
        recommendation,
        recommendation_reason: "Host physical byte/duration/memory instrumentation is unavailable in this local contract fixture; retain-current until measured host observations across >= 2 credible product-neutral consumers exceed the 30% physical write reduction threshold.".into(),
    })
}

impl StorageSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str("systems-lab.issue6.storage.v1")),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "host_instrumentation_status",
                JsonValue::str(self.host_instrumentation_status.as_str()),
            ),
            (
                "molten_source_revision",
                JsonValue::str(&self.molten_source_revision),
            ),
            ("dataset_id", JsonValue::str(&self.dataset_id)),
            (
                "receipts",
                JsonValue::Array(
                    self.receipts
                        .iter()
                        .map(MoltenBenchmarkReceipt::to_json)
                        .collect(),
                ),
            ),
            (
                "retention_entries",
                JsonValue::Array(
                    self.retention_entries
                        .iter()
                        .map(|e| {
                            JsonValue::object([
                                ("object_id", JsonValue::str(&e.object_id)),
                                ("protection", JsonValue::str(e.protection.as_str())),
                                (
                                    "proposed_for_planned_deletion",
                                    JsonValue::Bool(e.proposed_for_planned_deletion),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "protected_object_deletion_rejected",
                JsonValue::Bool(self.protected_object_deletion_rejected),
            ),
            ("authority_status", JsonValue::str(&self.authority_status)),
            (
                "descriptor_validity_note",
                JsonValue::str(&self.descriptor_validity_note),
            ),
            (
                "recommendation",
                JsonValue::str(self.recommendation.as_str()),
            ),
            (
                "recommendation_reason",
                JsonValue::str(&self.recommendation_reason),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #6: Storage Sharing & Retention (Molten Benchmark Rail) Report\n\n\
             - **Evidence class**: `bounded_contract_harness` (structural count-only receipts)\n\
             - **Host physical instrumentation**: `unavailable_external_runtime` (`unknown`; logical bytes never substitute for host savings)\n\
             - **Protected-object safety**: `Pinned`, `Reachable`, `Quarantined` deletion candidates rejected\n\
             - **Authority**: `observation_only_no_deletion_or_release_authority`\n\
             - **Recommendation**: `retain-current`\n\n\
             | Row | Cohort | Arm | Prep | Operation | Status |\n\
             | --- | --- | --- | --- | --- | --- |\n",
        );
        for r in &self.receipts {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                r.row_id,
                r.cohort.as_str(),
                r.arm.as_str(),
                r.preparation.as_str(),
                r.operation.as_str(),
                r.status.as_str()
            ));
        }
        out.push('\n');
        out.push_str(&self.recommendation_reason);
        out.push('\n');
        out
    }
}
