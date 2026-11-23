//! Issue #10: Exclusive lifecycle accounting with conserved elapsed-time totals
//! (Fursoy HPM priority-selector pattern), source measurement boundary joins
//! (Inference #11 readiness + Fabric #5 transfer), low-precision learning-cycle
//! profile (RSI #88 / Inference #26), and optional default-off Eunomia offline
//! semantic cost attribution.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{
    scan_for_forbidden_content, ComparativeOutcome, EvidenceClass, EvidenceValue,
};
use crate::json::JsonValue;

pub const PRIORITY_POLICY_V1: &str = "exclusive-priority-policy.v1";
pub const SEMANTIC_RULES_V1: &str = "eunomia-semantic-rules.v1";
pub const MAX_SEMANTIC_ROWS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MeasuredEntityKind {
    TaskAttempt,
    Worker,
    Deployment,
}

impl MeasuredEntityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TaskAttempt => "task_attempt",
            Self::Worker => "worker",
            Self::Deployment => "deployment",
        }
    }
}

/// Exclusive elapsed-time categories assigned by deterministic priority order.
/// Highest priority wins on overlapping sub-intervals; gaps/missing endpoints or
/// clock discontinuities map explicitly to `UnknownCoverage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExclusiveCategory {
    UnknownCoverage,
    Recovery,
    Cleanup,
    Checking,
    Execution,
    Preparation,
    QueueWait,
    IdleOther,
}

impl ExclusiveCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownCoverage => "unknown_coverage",
            Self::Recovery => "recovery",
            Self::Cleanup => "cleanup",
            Self::Checking => "checking",
            Self::Execution => "execution",
            Self::Preparation => "preparation",
            Self::QueueWait => "queue_wait",
            Self::IdleOther => "idle_other",
        }
    }

    /// Versioned deterministic priority selector (lower rank = higher priority).
    /// `UnknownCoverage` takes precedence whenever observation integrity is broken
    /// (missing endpoint or clock discontinuity) so gaps are never hidden.
    pub fn priority_rank(self) -> u8 {
        match self {
            Self::UnknownCoverage => 0,
            Self::Recovery => 1,
            Self::Cleanup => 2,
            Self::Checking => 3,
            Self::Execution => 4,
            Self::Preparation => 5,
            Self::QueueWait => 6,
            Self::IdleOther => 7,
        }
    }

    pub fn all() -> [Self; 8] {
        [
            Self::Preparation,
            Self::QueueWait,
            Self::Execution,
            Self::Checking,
            Self::Recovery,
            Self::Cleanup,
            Self::IdleOther,
            Self::UnknownCoverage,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawLifecycleInterval {
    pub observation_id: String,
    pub source_owner: String,
    pub entity_id: String,
    pub deployment_generation: String,
    pub category: ExclusiveCategory,
    pub start_tick: Option<u64>,
    pub end_tick: Option<u64>,
    pub shared_deployment_work: bool,
    pub retry_or_cancelled: bool,
    pub activity_label: String,
    pub outcome_label: String,
}

impl RawLifecycleInterval {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("observation_id", JsonValue::str(&self.observation_id)),
            ("source_owner", JsonValue::str(&self.source_owner)),
            ("entity_id", JsonValue::str(&self.entity_id)),
            (
                "deployment_generation",
                JsonValue::str(&self.deployment_generation),
            ),
            ("category", JsonValue::str(self.category.as_str())),
            ("start_tick", JsonValue::opt_u64(self.start_tick)),
            ("end_tick", JsonValue::opt_u64(self.end_tick)),
            (
                "shared_deployment_work",
                JsonValue::Bool(self.shared_deployment_work),
            ),
            (
                "retry_or_cancelled",
                JsonValue::Bool(self.retry_or_cancelled),
            ),
            ("activity_label", JsonValue::str(&self.activity_label)),
            ("outcome_label", JsonValue::str(&self.outcome_label)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExclusivePartitionReport {
    pub trace_id: String,
    pub evidence_class: EvidenceClass,
    pub entity_kind: MeasuredEntityKind,
    pub entity_id: String,
    pub clock_basis: String,
    pub clock_tolerance_ticks: u64,
    pub priority_policy_version: String,
    pub window_start_tick: u64,
    pub window_end_tick: u64,
    pub declared_elapsed_ticks: u64,
    pub exclusive_durations_ticks: BTreeMap<ExclusiveCategory, u64>,
    pub exclusive_sum_ticks: u64,
    pub conservation_verified: bool,
    pub overlapping_raw_span_totals_ticks: BTreeMap<ExclusiveCategory, u64>,
    pub overlapping_event_counts: BTreeMap<ExclusiveCategory, u64>,
    pub resource_time_integral_units: u64,
    pub shared_deployment_generations_counted_once: Vec<String>,
    pub duplicate_observations_deduplicated: usize,
    pub out_of_order_observations_sorted: usize,
    pub missing_endpoint_observations: usize,
    pub clock_discontinuity_detected: bool,
    pub complete_accounting_claim_allowed: bool,
    pub raw_observations: Vec<RawLifecycleInterval>,
    pub elementary_segments: Vec<ElementaryExclusiveSegment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementaryExclusiveSegment {
    pub start_tick: u64,
    pub end_tick: u64,
    pub owner_category: ExclusiveCategory,
    pub entity_id: String,
    pub activity_label: String,
    pub outcome_label: String,
}

impl ExclusivePartitionReport {
    pub fn to_json(&self) -> JsonValue {
        let mut excl = BTreeMap::new();
        for cat in ExclusiveCategory::all() {
            excl.insert(
                cat.as_str().to_string(),
                JsonValue::UInt(*self.exclusive_durations_ticks.get(&cat).unwrap_or(&0)),
            );
        }
        let mut raw_spans = BTreeMap::new();
        for cat in ExclusiveCategory::all() {
            raw_spans.insert(
                cat.as_str().to_string(),
                JsonValue::UInt(
                    *self
                        .overlapping_raw_span_totals_ticks
                        .get(&cat)
                        .unwrap_or(&0),
                ),
            );
        }
        let mut evt_counts = BTreeMap::new();
        for cat in ExclusiveCategory::all() {
            evt_counts.insert(
                cat.as_str().to_string(),
                JsonValue::UInt(*self.overlapping_event_counts.get(&cat).unwrap_or(&0)),
            );
        }
        JsonValue::object([
            ("trace_id", JsonValue::str(&self.trace_id)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            ("entity_kind", JsonValue::str(self.entity_kind.as_str())),
            ("entity_id", JsonValue::str(&self.entity_id)),
            ("clock_basis", JsonValue::str(&self.clock_basis)),
            (
                "clock_tolerance_ticks",
                JsonValue::UInt(self.clock_tolerance_ticks),
            ),
            (
                "priority_policy_version",
                JsonValue::str(&self.priority_policy_version),
            ),
            ("window_start_tick", JsonValue::UInt(self.window_start_tick)),
            ("window_end_tick", JsonValue::UInt(self.window_end_tick)),
            (
                "declared_elapsed_ticks",
                JsonValue::UInt(self.declared_elapsed_ticks),
            ),
            ("exclusive_durations_ticks", JsonValue::Object(excl)),
            (
                "exclusive_sum_ticks",
                JsonValue::UInt(self.exclusive_sum_ticks),
            ),
            (
                "conservation_verified",
                JsonValue::Bool(self.conservation_verified),
            ),
            (
                "overlapping_raw_span_totals_ticks",
                JsonValue::Object(raw_spans),
            ),
            ("overlapping_event_counts", JsonValue::Object(evt_counts)),
            (
                "resource_time_integral_units",
                JsonValue::UInt(self.resource_time_integral_units),
            ),
            (
                "shared_deployment_generations_counted_once",
                JsonValue::Array(
                    self.shared_deployment_generations_counted_once
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "duplicate_observations_deduplicated",
                JsonValue::UInt(self.duplicate_observations_deduplicated as u64),
            ),
            (
                "out_of_order_observations_sorted",
                JsonValue::UInt(self.out_of_order_observations_sorted as u64),
            ),
            (
                "missing_endpoint_observations",
                JsonValue::UInt(self.missing_endpoint_observations as u64),
            ),
            (
                "clock_discontinuity_detected",
                JsonValue::Bool(self.clock_discontinuity_detected),
            ),
            (
                "complete_accounting_claim_allowed",
                JsonValue::Bool(self.complete_accounting_claim_allowed),
            ),
            (
                "raw_observation_count",
                JsonValue::UInt(self.raw_observations.len() as u64),
            ),
            (
                "raw_observations",
                JsonValue::Array(
                    self.raw_observations
                        .iter()
                        .map(RawLifecycleInterval::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Partition an observation window `[window_start, window_end)` into mutually
/// exclusive intervals using deterministic priority tie-breaking so that
/// `sum(exclusive_durations) == declared_elapsed_ticks`.
/// Overlapping spans, event counts, and resource-time integrals are kept strictly
/// separate. Missing endpoints or clock discontinuities mark `UnknownCoverage`
/// and forbid a complete-accounting claim.
#[allow(clippy::too_many_arguments)]
pub fn partition_exclusive_lifecycle(
    trace_id: &str,
    evidence_class: EvidenceClass,
    entity_kind: MeasuredEntityKind,
    entity_id: &str,
    clock_basis: &str,
    window_start_tick: u64,
    window_end_tick: u64,
    raw: &[RawLifecycleInterval],
) -> Result<ExclusivePartitionReport, String> {
    if trace_id.is_empty() || entity_id.is_empty() {
        return Err("trace_id and entity_id must be non-empty".into());
    }
    if window_end_tick < window_start_tick {
        return Err("window_end_tick cannot precede window_start_tick".into());
    }
    let declared_elapsed_ticks = window_end_tick - window_start_tick;

    // Detect out-of-order arrivals and deduplicate identical observation_ids
    let mut seen_ids = BTreeSet::new();
    let mut deduped: Vec<RawLifecycleInterval> = Vec::new();
    let mut duplicate_count = 0usize;
    let mut out_of_order_count = 0usize;
    let mut last_start: Option<u64> = None;

    for obs in raw {
        if !seen_ids.insert(obs.observation_id.clone()) {
            duplicate_count += 1;
            continue;
        }
        if let Some(s) = obs.start_tick {
            if let Some(prev) = last_start {
                if s < prev {
                    out_of_order_count += 1;
                }
            }
            last_start = Some(s);
        }
        deduped.push(obs.clone());
    }

    // Sort deterministically by (start_tick, end_tick, observation_id)
    deduped.sort_by(|a, b| {
        a.start_tick
            .cmp(&b.start_tick)
            .then_with(|| a.end_tick.cmp(&b.end_tick))
            .then_with(|| a.observation_id.cmp(&b.observation_id))
    });

    let mut missing_endpoint_observations = 0usize;
    let mut clock_discontinuity_detected = false;
    let mut overlapping_raw_span_totals_ticks: BTreeMap<ExclusiveCategory, u64> = BTreeMap::new();
    let mut overlapping_event_counts: BTreeMap<ExclusiveCategory, u64> = BTreeMap::new();
    let mut shared_gens: BTreeSet<String> = BTreeSet::new();
    let mut shared_gen_span_credited: BTreeSet<String> = BTreeSet::new();
    let mut resource_time_integral_units = 0u64;

    // Normalized active spans within [window_start, window_end)
    struct ActiveSpan<'a> {
        start: u64,
        end: u64,
        category: ExclusiveCategory,
        obs: &'a RawLifecycleInterval,
    }

    let mut active_spans: Vec<ActiveSpan<'_>> = Vec::new();
    let mut cut_points: BTreeSet<u64> = BTreeSet::new();
    cut_points.insert(window_start_tick);
    cut_points.insert(window_end_tick);

    for obs in &deduped {
        *overlapping_event_counts.entry(obs.category).or_insert(0) += 1;
        if obs.shared_deployment_work {
            shared_gens.insert(obs.deployment_generation.clone());
        }

        match (obs.start_tick, obs.end_tick) {
            (Some(s), Some(e)) => {
                if e < s {
                    // Backward clock jump -> explicit clock discontinuity
                    clock_discontinuity_detected = true;
                    let clamped_s = s.clamp(window_start_tick, window_end_tick);
                    let clamped_e = e.clamp(window_start_tick, window_end_tick);
                    let (lo, hi) = if clamped_e < clamped_s {
                        (clamped_e, clamped_s)
                    } else {
                        (clamped_s, clamped_e)
                    };
                    if hi > lo {
                        cut_points.insert(lo);
                        cut_points.insert(hi);
                        active_spans.push(ActiveSpan {
                            start: lo,
                            end: hi,
                            category: ExclusiveCategory::UnknownCoverage,
                            obs,
                        });
                    } else if window_end_tick > window_start_tick {
                        // Mark whole window suspect if discontinuity collapsed to point
                        active_spans.push(ActiveSpan {
                            start: window_start_tick,
                            end: window_end_tick,
                            category: ExclusiveCategory::UnknownCoverage,
                            obs,
                        });
                    }
                } else {
                    let lo = s.max(window_start_tick);
                    let hi = e.min(window_end_tick);
                    if hi > lo {
                        let span_len = hi - lo;
                        *overlapping_raw_span_totals_ticks
                            .entry(obs.category)
                            .or_insert(0) += span_len;
                        // Shared deployment resource-time counted ONCE per deployment_generation
                        if obs.shared_deployment_work {
                            if shared_gen_span_credited.insert(obs.deployment_generation.clone()) {
                                resource_time_integral_units =
                                    resource_time_integral_units.saturating_add(span_len);
                            }
                        } else {
                            resource_time_integral_units =
                                resource_time_integral_units.saturating_add(span_len);
                        }
                        cut_points.insert(lo);
                        cut_points.insert(hi);
                        active_spans.push(ActiveSpan {
                            start: lo,
                            end: hi,
                            category: obs.category,
                            obs,
                        });
                    }
                }
            }
            (Some(s), None) => {
                missing_endpoint_observations += 1;
                let lo = s.clamp(window_start_tick, window_end_tick);
                if window_end_tick > lo {
                    cut_points.insert(lo);
                    active_spans.push(ActiveSpan {
                        start: lo,
                        end: window_end_tick,
                        category: ExclusiveCategory::UnknownCoverage,
                        obs,
                    });
                }
            }
            (None, Some(e)) => {
                missing_endpoint_observations += 1;
                let hi = e.clamp(window_start_tick, window_end_tick);
                if hi > window_start_tick {
                    cut_points.insert(hi);
                    active_spans.push(ActiveSpan {
                        start: window_start_tick,
                        end: hi,
                        category: ExclusiveCategory::UnknownCoverage,
                        obs,
                    });
                }
            }
            (None, None) => {
                missing_endpoint_observations += 1;
                if window_end_tick > window_start_tick {
                    active_spans.push(ActiveSpan {
                        start: window_start_tick,
                        end: window_end_tick,
                        category: ExclusiveCategory::UnknownCoverage,
                        obs,
                    });
                }
            }
        }
    }

    let points: Vec<u64> = cut_points.into_iter().collect();
    let mut exclusive_durations_ticks: BTreeMap<ExclusiveCategory, u64> = BTreeMap::new();
    for cat in ExclusiveCategory::all() {
        exclusive_durations_ticks.insert(cat, 0);
    }
    let mut elementary_segments: Vec<ElementaryExclusiveSegment> = Vec::new();

    for pair in points.windows(2) {
        let seg_start = pair[0];
        let seg_end = pair[1];
        if seg_end <= seg_start {
            continue;
        }
        let duration = seg_end - seg_start;
        // Pick highest-priority active span covering [seg_start, seg_end)
        let winner = active_spans
            .iter()
            .filter(|sp| sp.start <= seg_start && sp.end >= seg_end)
            .min_by(|a, b| {
                a.category
                    .priority_rank()
                    .cmp(&b.category.priority_rank())
                    .then_with(|| a.obs.observation_id.cmp(&b.obs.observation_id))
            });

        let (owner_category, activity_label, outcome_label) = match winner {
            Some(sp) => (
                sp.category,
                if sp.category == ExclusiveCategory::UnknownCoverage {
                    "unclassified_unknown_gap".to_string()
                } else {
                    sp.obs.activity_label.clone()
                },
                sp.obs.outcome_label.clone(),
            ),
            None => (
                ExclusiveCategory::IdleOther,
                "idle_unattributed".to_string(),
                "idle".to_string(),
            ),
        };
        *exclusive_durations_ticks.entry(owner_category).or_insert(0) += duration;
        elementary_segments.push(ElementaryExclusiveSegment {
            start_tick: seg_start,
            end_tick: seg_end,
            owner_category,
            entity_id: entity_id.to_string(),
            activity_label,
            outcome_label,
        });
    }

    let exclusive_sum_ticks: u64 = exclusive_durations_ticks.values().copied().sum();
    let conservation_verified = exclusive_sum_ticks == declared_elapsed_ticks;
    let unknown_ticks = *exclusive_durations_ticks
        .get(&ExclusiveCategory::UnknownCoverage)
        .unwrap_or(&0);
    let complete_accounting_claim_allowed = conservation_verified
        && unknown_ticks == 0
        && missing_endpoint_observations == 0
        && !clock_discontinuity_detected;

    Ok(ExclusivePartitionReport {
        trace_id: trace_id.to_string(),
        evidence_class,
        entity_kind,
        entity_id: entity_id.to_string(),
        clock_basis: clock_basis.to_string(),
        clock_tolerance_ticks: 0,
        priority_policy_version: PRIORITY_POLICY_V1.to_string(),
        window_start_tick,
        window_end_tick,
        declared_elapsed_ticks,
        exclusive_durations_ticks,
        exclusive_sum_ticks,
        conservation_verified,
        overlapping_raw_span_totals_ticks,
        overlapping_event_counts,
        resource_time_integral_units,
        shared_deployment_generations_counted_once: shared_gens.into_iter().collect(),
        duplicate_observations_deduplicated: duplicate_count,
        out_of_order_observations_sorted: out_of_order_count,
        missing_endpoint_observations,
        clock_discontinuity_detected,
        complete_accounting_claim_allowed,
        raw_observations: deduped,
        elementary_segments,
    })
}

// ---------------------------------------------------------------------------
// Low-Precision Learning-Cycle Profile (RSI #88 + Inference #26)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedTargetStatus {
    ReachedTarget,
    FailedToTarget,
    BudgetExhaustedCensored,
    FailedUpdateOrRestore,
}

impl SeedTargetStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReachedTarget => "reached_target",
            Self::FailedToTarget => "failed_to_target",
            Self::BudgetExhaustedCensored => "budget_exhausted_censored",
            Self::FailedUpdateOrRestore => "failed_update_or_restore",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearningCycleSeedRecord {
    pub seed_id: String,
    pub parent_generation: String,
    pub candidate_generation: String,
    pub precision_recipe: String,
    pub observed_backend_kernel: String,
    pub target_status: SeedTargetStatus,
    pub cycles_completed: u64,
    pub final_loss_milli: EvidenceValue<u64>,
    pub numerical_validity_ok: bool,
    pub protocol_valid_rollouts: u64,
    pub low_reward_valid_rollouts_admitted: u64,
    pub complete_task_quality_bps: EvidenceValue<u64>,
    pub retention_score_bps: EvidenceValue<u64>,
    pub frozen_quality_target_bps: u64,
    pub frozen_retention_target_bps: u64,
    pub promotion_eligible: bool,
    pub partition: ExclusivePartitionReport,
}

impl LearningCycleSeedRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("seed_id", JsonValue::str(&self.seed_id)),
            ("parent_generation", JsonValue::str(&self.parent_generation)),
            (
                "candidate_generation",
                JsonValue::str(&self.candidate_generation),
            ),
            ("precision_recipe", JsonValue::str(&self.precision_recipe)),
            (
                "observed_backend_kernel",
                JsonValue::str(&self.observed_backend_kernel),
            ),
            ("target_status", JsonValue::str(self.target_status.as_str())),
            ("cycles_completed", JsonValue::UInt(self.cycles_completed)),
            ("final_loss_milli", self.final_loss_milli.to_json()),
            (
                "numerical_validity_ok",
                JsonValue::Bool(self.numerical_validity_ok),
            ),
            (
                "protocol_valid_rollouts",
                JsonValue::UInt(self.protocol_valid_rollouts),
            ),
            (
                "low_reward_valid_rollouts_admitted",
                JsonValue::UInt(self.low_reward_valid_rollouts_admitted),
            ),
            (
                "complete_task_quality_bps",
                self.complete_task_quality_bps.to_json(),
            ),
            ("retention_score_bps", self.retention_score_bps.to_json()),
            (
                "frozen_quality_target_bps",
                JsonValue::UInt(self.frozen_quality_target_bps),
            ),
            (
                "frozen_retention_target_bps",
                JsonValue::UInt(self.frozen_retention_target_bps),
            ),
            (
                "promotion_eligible",
                JsonValue::Bool(self.promotion_eligible),
            ),
            ("exclusive_partition", self.partition.to_json()),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearningCycleCohortSummary {
    pub cohort_id: String,
    pub changed_factor: String,
    pub data_task_checker_id: String,
    pub trainable_params_label: String,
    pub optimizer_config: String,
    pub hardware_topology: String,
    pub finite_budget_ticks: u64,
    pub seeds_planned: usize,
    pub seeds_reached_target: usize,
    pub seeds_failed_to_target: usize,
    pub seeds_censored: usize,
    pub seeds_failed_update_or_restore: usize,
    pub comparative_outcome: ComparativeOutcome,
    pub physical_time_to_quality_seconds: EvidenceValue<u64>,
    pub seeds: Vec<LearningCycleSeedRecord>,
}

impl LearningCycleCohortSummary {
    pub fn conserved(&self) -> bool {
        self.seeds_reached_target
            + self.seeds_failed_to_target
            + self.seeds_censored
            + self.seeds_failed_update_or_restore
            == self.seeds_planned
            && self.seeds.len() == self.seeds_planned
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("cohort_id", JsonValue::str(&self.cohort_id)),
            ("changed_factor", JsonValue::str(&self.changed_factor)),
            (
                "data_task_checker_id",
                JsonValue::str(&self.data_task_checker_id),
            ),
            (
                "trainable_params_label",
                JsonValue::str(&self.trainable_params_label),
            ),
            ("optimizer_config", JsonValue::str(&self.optimizer_config)),
            ("hardware_topology", JsonValue::str(&self.hardware_topology)),
            (
                "finite_budget_ticks",
                JsonValue::UInt(self.finite_budget_ticks),
            ),
            ("seeds_planned", JsonValue::UInt(self.seeds_planned as u64)),
            (
                "seeds_reached_target",
                JsonValue::UInt(self.seeds_reached_target as u64),
            ),
            (
                "seeds_failed_to_target",
                JsonValue::UInt(self.seeds_failed_to_target as u64),
            ),
            (
                "seeds_censored",
                JsonValue::UInt(self.seeds_censored as u64),
            ),
            (
                "seeds_failed_update_or_restore",
                JsonValue::UInt(self.seeds_failed_update_or_restore as u64),
            ),
            ("population_conserved", JsonValue::Bool(self.conserved())),
            (
                "comparative_outcome",
                JsonValue::str(self.comparative_outcome.as_str()),
            ),
            (
                "physical_time_to_quality_seconds",
                self.physical_time_to_quality_seconds.to_json(),
            ),
            (
                "seeds",
                JsonValue::Array(
                    self.seeds
                        .iter()
                        .map(LearningCycleSeedRecord::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Eunomia Optional Offline Semantic Cost Attribution (Default-Off Diagnostic)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticFoldedRow {
    pub stack_key: String,
    pub task_attempt: String,
    pub phase: String,
    pub activity: String,
    pub outcome: String,
    pub exclusive_ticks: u64,
    pub advisory_intent_label: String,
}

impl SemanticFoldedRow {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("stack_key", JsonValue::str(&self.stack_key)),
            ("task_attempt", JsonValue::str(&self.task_attempt)),
            ("phase", JsonValue::str(&self.phase)),
            ("activity", JsonValue::str(&self.activity)),
            ("outcome", JsonValue::str(&self.outcome)),
            ("exclusive_ticks", JsonValue::UInt(self.exclusive_ticks)),
            (
                "advisory_intent_label",
                JsonValue::str(&self.advisory_intent_label),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticAttributionExport {
    pub enabled_by_default: bool,
    pub source_trace_id: String,
    pub rules_version: String,
    pub advisory_label_disclaimer: String,
    pub optional_model_tagger_used: bool,
    pub rows: Vec<SemanticFoldedRow>,
    pub unclassified_ticks: u64,
    pub folded_total_ticks: u64,
    pub source_exclusive_total_ticks: u64,
    pub reconciles_with_exclusive_partition: bool,
    pub overlapping_span_total_ticks_separate: u64,
    pub input_tokens: EvidenceValue<u64>,
    pub output_tokens: EvidenceValue<u64>,
    pub cache_read_tokens: EvidenceValue<u64>,
    pub currency_cost_microusd: EvidenceValue<u64>,
    pub currency_price_basis: Option<String>,
    pub mutates_source_or_authority: bool,
}

fn classify_activity_intent(activity: &str) -> (&'static str, bool) {
    if activity.contains("explore") || activity.contains("inspect") {
        ("exploration_advisory", true)
    } else if activity.contains("check") || activity.contains("verify") {
        ("verification_advisory", true)
    } else if activity.contains("repair") || activity.contains("patch") || activity.contains("exec")
    {
        ("repair_execution_advisory", true)
    } else if activity.contains("transfer")
        || activity.contains("load")
        || activity.contains("prep")
    {
        ("preparation_hydration_advisory", true)
    } else if activity.contains("recover") || activity.contains("cleanup") {
        ("recovery_cleanup_advisory", true)
    } else {
        ("unclassified", false)
    }
}

/// Export an optional offline Eunomia-style folded-stack attribution strictly from
/// an existing exclusive partition, ensuring 100% elapsed-time reconciliation and
/// rejecting sensitive payloads/paths.
pub fn export_offline_semantic_attribution(
    partition: &ExclusivePartitionReport,
    input_tokens: EvidenceValue<u64>,
    output_tokens: EvidenceValue<u64>,
    cache_read_tokens: EvidenceValue<u64>,
    currency_cost_microusd: EvidenceValue<u64>,
    currency_price_basis: Option<String>,
) -> Result<SemanticAttributionExport, String> {
    if matches!(
        currency_cost_microusd,
        EvidenceValue::Measured(_) | EvidenceValue::Derived(_)
    ) && currency_price_basis.is_none()
    {
        return Err("currency cost requires an explicitly identified price basis".into());
    }

    let mut aggregated: BTreeMap<(String, String, String, String, String), u64> = BTreeMap::new();
    let mut unclassified_ticks = 0u64;

    for seg in &partition.elementary_segments {
        scan_for_forbidden_content("semantic-activity", &seg.activity_label)?;
        scan_for_forbidden_content("semantic-entity", &seg.entity_id)?;
        let dur = seg.end_tick - seg.start_tick;
        let (intent, classified) = classify_activity_intent(&seg.activity_label);
        if !classified {
            unclassified_ticks = unclassified_ticks.saturating_add(dur);
        }
        let key = (
            seg.entity_id.clone(),
            seg.owner_category.as_str().to_string(),
            seg.activity_label.clone(),
            seg.outcome_label.clone(),
            intent.to_string(),
        );
        *aggregated.entry(key).or_insert(0) += dur;
    }

    if aggregated.len() > MAX_SEMANTIC_ROWS {
        return Err(format!(
            "semantic attribution row cardinality {} exceeds bound {MAX_SEMANTIC_ROWS}",
            aggregated.len()
        ));
    }

    let mut rows = Vec::with_capacity(aggregated.len());
    let mut folded_total_ticks = 0u64;
    for ((entity, phase, activity, outcome, intent), ticks) in aggregated {
        folded_total_ticks = folded_total_ticks.saturating_add(ticks);
        let stack_key = format!("{entity};{phase};{activity};{outcome}");
        rows.push(SemanticFoldedRow {
            stack_key,
            task_attempt: entity,
            phase,
            activity,
            outcome,
            exclusive_ticks: ticks,
            advisory_intent_label: intent,
        });
    }

    let overlapping_span_total_ticks_separate: u64 = partition
        .overlapping_raw_span_totals_ticks
        .values()
        .copied()
        .sum();
    let reconciles_with_exclusive_partition = folded_total_ticks == partition.exclusive_sum_ticks;

    Ok(SemanticAttributionExport {
        enabled_by_default: false,
        source_trace_id: partition.trace_id.clone(),
        rules_version: SEMANTIC_RULES_V1.to_string(),
        advisory_label_disclaimer: "Inferred semantic intent is a deterministic advisory label, not verified task semantics; a wider bar does not establish that removing an activity improves accepted work.".to_string(),
        optional_model_tagger_used: false,
        rows,
        unclassified_ticks,
        folded_total_ticks,
        source_exclusive_total_ticks: partition.exclusive_sum_ticks,
        reconciles_with_exclusive_partition,
        overlapping_span_total_ticks_separate,
        input_tokens,
        output_tokens,
        cache_read_tokens,
        currency_cost_microusd,
        currency_price_basis,
        mutates_source_or_authority: false,
    })
}

impl SemanticAttributionExport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "enabled_by_default",
                JsonValue::Bool(self.enabled_by_default),
            ),
            ("source_trace_id", JsonValue::str(&self.source_trace_id)),
            ("rules_version", JsonValue::str(&self.rules_version)),
            (
                "advisory_label_disclaimer",
                JsonValue::str(&self.advisory_label_disclaimer),
            ),
            (
                "optional_model_tagger_used",
                JsonValue::Bool(self.optional_model_tagger_used),
            ),
            (
                "unclassified_ticks",
                JsonValue::UInt(self.unclassified_ticks),
            ),
            (
                "folded_total_ticks",
                JsonValue::UInt(self.folded_total_ticks),
            ),
            (
                "source_exclusive_total_ticks",
                JsonValue::UInt(self.source_exclusive_total_ticks),
            ),
            (
                "reconciles_with_exclusive_partition",
                JsonValue::Bool(self.reconciles_with_exclusive_partition),
            ),
            (
                "overlapping_span_total_ticks_separate",
                JsonValue::UInt(self.overlapping_span_total_ticks_separate),
            ),
            ("input_tokens", self.input_tokens.to_json()),
            ("output_tokens", self.output_tokens.to_json()),
            ("cache_read_tokens", self.cache_read_tokens.to_json()),
            (
                "currency_cost_microusd",
                self.currency_cost_microusd.to_json(),
            ),
            (
                "currency_price_basis",
                JsonValue::opt_str(self.currency_price_basis.as_deref()),
            ),
            (
                "mutates_source_or_authority",
                JsonValue::Bool(self.mutates_source_or_authority),
            ),
            (
                "rows",
                JsonValue::Array(self.rows.iter().map(SemanticFoldedRow::to_json).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleAccountingSuiteReport {
    pub evidence_class: EvidenceClass,
    pub external_live_runtime: EvidenceClass,
    pub synthetic_fixture_trace: ExclusivePartitionReport,
    pub owner_adapter_joined_trace: ExclusivePartitionReport,
    pub edge_case_traces: Vec<ExclusivePartitionReport>,
    pub learning_cycle_cohorts: Vec<LearningCycleCohortSummary>,
    pub semantic_exports: Vec<SemanticAttributionExport>,
    pub wall_clock_throughput_tasks_per_sec: EvidenceValue<u64>,
    pub authority_disclaimer: String,
}

#[allow(clippy::too_many_arguments)]
fn obs(
    id: &str,
    owner: &str,
    entity: &str,
    gen: &str,
    cat: ExclusiveCategory,
    start: Option<u64>,
    end: Option<u64>,
    shared: bool,
    retry: bool,
    activity: &str,
    outcome: &str,
) -> RawLifecycleInterval {
    RawLifecycleInterval {
        observation_id: id.into(),
        source_owner: owner.into(),
        entity_id: entity.into(),
        deployment_generation: gen.into(),
        category: cat,
        start_tick: start,
        end_tick: end,
        shared_deployment_work: shared,
        retry_or_cancelled: retry,
        activity_label: activity.into(),
        outcome_label: outcome.into(),
    }
}

pub fn run_lifecycle_accounting_suite() -> Result<LifecycleAccountingSuiteReport, String> {
    // 1. Labeled synthetic fixture with coincident events, nested phases, retry & cleanup
    let synthetic_raw = vec![
        obs(
            "syn-01",
            "synthetic-harness",
            "task-1/attempt-1",
            "deploy-gen-1",
            ExclusiveCategory::Preparation,
            Some(0),
            Some(4),
            true,
            false,
            "prep_workspace",
            "ok",
        ),
        obs(
            "syn-02",
            "synthetic-harness",
            "task-1/attempt-1",
            "deploy-gen-1",
            ExclusiveCategory::QueueWait,
            Some(4),
            Some(7),
            false,
            false,
            "queue_admission_wait",
            "ok",
        ),
        obs(
            "syn-03",
            "synthetic-harness",
            "task-1/attempt-1",
            "deploy-gen-1",
            ExclusiveCategory::Execution,
            Some(7),
            Some(15),
            false,
            false,
            "repair_patch_exec",
            "failed_retry",
        ),
        // Overlapping recovery inside retry window
        obs(
            "syn-04",
            "synthetic-harness",
            "task-1/attempt-1",
            "deploy-gen-1",
            ExclusiveCategory::Recovery,
            Some(13),
            Some(17),
            false,
            true,
            "recover_failed_attempt",
            "retried",
        ),
        obs(
            "syn-05",
            "synthetic-harness",
            "task-1/attempt-2",
            "deploy-gen-1",
            ExclusiveCategory::Execution,
            Some(17),
            Some(23),
            false,
            false,
            "repair_patch_exec",
            "ok",
        ),
        obs(
            "syn-06",
            "synthetic-harness",
            "task-1/attempt-2",
            "deploy-gen-1",
            ExclusiveCategory::Checking,
            Some(23),
            Some(27),
            false,
            false,
            "verify_independent_check",
            "accepted",
        ),
        obs(
            "syn-07",
            "synthetic-harness",
            "task-1/attempt-2",
            "deploy-gen-1",
            ExclusiveCategory::Cleanup,
            Some(27),
            Some(30),
            false,
            false,
            "cleanup_sandbox",
            "cleaned",
        ),
    ];
    let synthetic_fixture_trace = partition_exclusive_lifecycle(
        "synthetic-task-lifecycle-v1",
        EvidenceClass::SyntheticTicks,
        MeasuredEntityKind::TaskAttempt,
        "task-1",
        "logical_ticks",
        0,
        32,
        &synthetic_raw,
    )?;

    // 2. Qualified owner-adapter trace joining Inference #11 readiness + Fabric #5 transfer
    //    without summing overlapping wall times.
    let owner_joined_raw = vec![
        obs(
            "inf11-load",
            "inference-lab#11",
            "deploy-spark-a",
            "deploy-gen-7",
            ExclusiveCategory::Preparation,
            Some(0),
            Some(12),
            true,
            false,
            "prep_model_load_readiness",
            "ready",
        ),
        // Fabric #5 transfer overlaps model load!
        obs(
            "fab5-xfer",
            "fabric-lab#5",
            "deploy-spark-a",
            "deploy-gen-7",
            ExclusiveCategory::Preparation,
            Some(2),
            Some(9),
            true,
            false,
            "transfer_weights_over_link",
            "landed",
        ),
        // Request overlaps tail of model load
        obs(
            "kiln56-req",
            "kiln#56",
            "deploy-spark-a",
            "deploy-gen-7",
            ExclusiveCategory::Execution,
            Some(10),
            Some(24),
            false,
            false,
            "exec_inference_request",
            "completed",
        ),
        obs(
            "kiln56-chk",
            "kiln#56",
            "deploy-spark-a",
            "deploy-gen-7",
            ExclusiveCategory::Checking,
            Some(24),
            Some(28),
            false,
            false,
            "verify_task_output",
            "accepted",
        ),
        obs(
            "molten-cln",
            "molten-adapter",
            "deploy-spark-a",
            "deploy-gen-7",
            ExclusiveCategory::Cleanup,
            Some(28),
            Some(30),
            false,
            false,
            "cleanup_temp_alloc",
            "released",
        ),
    ];
    let owner_adapter_joined_trace = partition_exclusive_lifecycle(
        "replayed-owner-adapter-join-inf11-fab5-v1",
        EvidenceClass::ReplayedObservations,
        MeasuredEntityKind::Deployment,
        "deploy-spark-a",
        "replayed_adapter_logical_ticks",
        0,
        30,
        &owner_joined_raw,
    )?;

    // 3. Adversarial edge-case traces
    // 3a. Duplicate + out-of-order + coincident + shared deployment single-count
    let dup_ooo_raw = vec![
        obs(
            "e2",
            "kiln",
            "worker-1",
            "deploy-shared-9",
            ExclusiveCategory::Execution,
            Some(10),
            Some(20),
            false,
            false,
            "exec_work",
            "ok",
        ),
        obs(
            "e1",
            "inference-lab",
            "worker-1",
            "deploy-shared-9",
            ExclusiveCategory::Preparation,
            Some(0),
            Some(10),
            true,
            false,
            "prep_shared_deploy",
            "ok",
        ),
        // Duplicate ID of e1
        obs(
            "e1",
            "inference-lab",
            "worker-1",
            "deploy-shared-9",
            ExclusiveCategory::Preparation,
            Some(0),
            Some(10),
            true,
            false,
            "prep_shared_deploy",
            "ok",
        ),
        // Second shared deployment record for same generation -> counted once in resource integral
        obs(
            "e3",
            "inference-lab",
            "worker-1",
            "deploy-shared-9",
            ExclusiveCategory::Preparation,
            Some(0),
            Some(10),
            true,
            false,
            "prep_shared_deploy_mirror",
            "ok",
        ),
    ];
    let edge_dup_ooo = partition_exclusive_lifecycle(
        "edge-duplicate-out-of-order-shared-v1",
        EvidenceClass::BoundedContractHarness,
        MeasuredEntityKind::Worker,
        "worker-1",
        "logical_ticks",
        0,
        20,
        &dup_ooo_raw,
    )?;

    // 3b. Missing endpoint -> explicit UnknownCoverage, complete_accounting_claim_allowed = false
    let missing_end_raw = vec![
        obs(
            "m1",
            "kiln",
            "task-interrupted",
            "deploy-gen-2",
            ExclusiveCategory::Execution,
            Some(0),
            Some(8),
            false,
            false,
            "exec_before_drop",
            "interrupted",
        ),
        obs(
            "m2",
            "kiln",
            "task-interrupted",
            "deploy-gen-2",
            ExclusiveCategory::Recovery,
            Some(8),
            None,
            false,
            true,
            "recover_missing_end",
            "unresolved",
        ),
    ];
    let edge_missing_endpoint = partition_exclusive_lifecycle(
        "edge-missing-endpoint-unknown-coverage-v1",
        EvidenceClass::BoundedContractHarness,
        MeasuredEntityKind::TaskAttempt,
        "task-interrupted",
        "logical_ticks",
        0,
        15,
        &missing_end_raw,
    )?;

    // 3c. Clock discontinuity (end < start) -> UnknownCoverage, complete_accounting_claim_allowed = false
    let clock_jump_raw = vec![
        obs(
            "c1",
            "kiln",
            "task-clock-jump",
            "deploy-gen-3",
            ExclusiveCategory::Execution,
            Some(0),
            Some(5),
            false,
            false,
            "exec_pre_jump",
            "ok",
        ),
        obs(
            "c2",
            "kiln",
            "task-clock-jump",
            "deploy-gen-3",
            ExclusiveCategory::Execution,
            Some(12),
            Some(7),
            false,
            false,
            "exec_backward_clock",
            "discontinuous",
        ),
    ];
    let edge_clock_discontinuity = partition_exclusive_lifecycle(
        "edge-clock-discontinuity-v1",
        EvidenceClass::BoundedContractHarness,
        MeasuredEntityKind::TaskAttempt,
        "task-clock-jump",
        "logical_ticks",
        0,
        15,
        &clock_jump_raw,
    )?;

    // 4. Low-precision learning-cycle profile (RSI #88 + Inference #26): bf16 baseline vs fp4 mixed precision
    let build_learning_seed = |seed_id: &str,
                               parent: &str,
                               cand: &str,
                               recipe: &str,
                               kernel: &str,
                               status: SeedTargetStatus,
                               cycles: u64,
                               loss: EvidenceValue<u64>,
                               num_ok: bool,
                               quality_bps: EvidenceValue<u64>,
                               retention_bps: EvidenceValue<u64>,
                               exec_end: u64,
                               budget: u64|
     -> Result<LearningCycleSeedRecord, String> {
        let trace = partition_exclusive_lifecycle(
            &format!("rsi88-{recipe}-{seed_id}"),
            EvidenceClass::BoundedContractHarness,
            MeasuredEntityKind::TaskAttempt,
            seed_id,
            "logical_ticks",
            0,
            budget,
            &[
                obs(
                    "prep",
                    "rsi-lab#88",
                    seed_id,
                    "train-gen-1",
                    ExclusiveCategory::Preparation,
                    Some(0),
                    Some(6),
                    true,
                    false,
                    "prep_compile_and_load",
                    "ok",
                ),
                obs(
                    "rollout-train",
                    "rsi-lab#88",
                    seed_id,
                    "train-gen-1",
                    ExclusiveCategory::Execution,
                    Some(6),
                    Some(exec_end),
                    false,
                    false,
                    "exec_rollout_fwd_bwd_opt_ckpt",
                    status.as_str(),
                ),
                obs(
                    "eval",
                    "rsi-lab#88",
                    seed_id,
                    "train-gen-1",
                    ExclusiveCategory::Checking,
                    Some(exec_end),
                    Some((exec_end + 4).min(budget)),
                    false,
                    false,
                    "verify_frozen_quality_retention",
                    status.as_str(),
                ),
                obs(
                    "cleanup",
                    "rsi-lab#88",
                    seed_id,
                    "train-gen-1",
                    ExclusiveCategory::Cleanup,
                    Some((exec_end + 4).min(budget)),
                    Some(budget),
                    false,
                    false,
                    "cleanup_checkpoint_scratch",
                    "cleaned",
                ),
            ],
        )?;
        let target_q = 8200u64;
        let target_r = 9000u64;
        let promo = status == SeedTargetStatus::ReachedTarget
            && num_ok
            && quality_bps
                .measured_or_derived()
                .is_some_and(|q| q >= target_q)
            && retention_bps
                .measured_or_derived()
                .is_some_and(|r| r >= target_r);
        Ok(LearningCycleSeedRecord {
            seed_id: seed_id.into(),
            parent_generation: parent.into(),
            candidate_generation: cand.into(),
            precision_recipe: recipe.into(),
            observed_backend_kernel: kernel.into(),
            target_status: status,
            cycles_completed: cycles,
            final_loss_milli: loss,
            numerical_validity_ok: num_ok,
            protocol_valid_rollouts: 120,
            low_reward_valid_rollouts_admitted: 34,
            complete_task_quality_bps: quality_bps,
            retention_score_bps: retention_bps,
            frozen_quality_target_bps: target_q,
            frozen_retention_target_bps: target_r,
            promotion_eligible: promo,
            partition: trace,
        })
    };

    // Matched 3-seed cohort (seed-101, seed-102, seed-103) across both bf16 and fp4 arms
    let bf16_seeds = vec![
        build_learning_seed(
            "seed-101",
            "gen-parent-0",
            "gen-bf16-101",
            "bf16-baseline",
            "contract-ref-bf16",
            SeedTargetStatus::ReachedTarget,
            10,
            EvidenceValue::Derived(412),
            true,
            EvidenceValue::Derived(8450),
            EvidenceValue::Derived(9200),
            40,
            48,
        )?,
        build_learning_seed(
            "seed-102",
            "gen-parent-0",
            "gen-bf16-102",
            "bf16-baseline",
            "contract-ref-bf16",
            SeedTargetStatus::BudgetExhaustedCensored,
            10,
            EvidenceValue::Derived(510),
            true,
            EvidenceValue::Derived(7900),
            EvidenceValue::Derived(9150),
            42,
            48,
        )?,
        build_learning_seed(
            "seed-103",
            "gen-parent-0",
            "gen-bf16-103",
            "bf16-baseline",
            "contract-ref-bf16",
            SeedTargetStatus::ReachedTarget,
            10,
            EvidenceValue::Derived(420),
            true,
            EvidenceValue::Derived(8350),
            EvidenceValue::Derived(9120),
            40,
            48,
        )?,
    ];
    let fp4_seeds = vec![
        build_learning_seed(
            "seed-101",
            "gen-parent-0",
            "gen-fp4-101",
            "fp4-mixed-precision",
            "contract-ref-fp4",
            SeedTargetStatus::ReachedTarget,
            10,
            EvidenceValue::Derived(425),
            true,
            EvidenceValue::Derived(8300),
            EvidenceValue::Derived(9050),
            30,
            48,
        )?,
        build_learning_seed(
            "seed-102",
            "gen-parent-0",
            "gen-fp4-102",
            "fp4-mixed-precision",
            "contract-ref-fp4",
            SeedTargetStatus::FailedToTarget,
            10,
            EvidenceValue::Derived(690),
            true,
            EvidenceValue::Derived(7400),
            EvidenceValue::Derived(8400),
            30,
            48,
        )?,
        build_learning_seed(
            "seed-103",
            "gen-parent-0",
            "gen-fp4-103",
            "fp4-mixed-precision",
            "contract-ref-fp4",
            SeedTargetStatus::FailedUpdateOrRestore,
            4,
            EvidenceValue::Unknown {
                reason: "non-finite gradient aborted update; checkpoint refused".into(),
            },
            false,
            EvidenceValue::Unknown {
                reason: "aborted update never reached quality evaluation; Unknown != 0".into(),
            },
            EvidenceValue::Unknown {
                reason: "aborted update never reached retention evaluation; Unknown != 0".into(),
            },
            18,
            48,
        )?,
    ];

    let summarize_cohort = |cohort_id: &str,
                            changed_factor: &str,
                            seeds: Vec<LearningCycleSeedRecord>| {
        let planned = seeds.len();
        let reached = seeds
            .iter()
            .filter(|s| s.target_status == SeedTargetStatus::ReachedTarget)
            .count();
        let failed_target = seeds
            .iter()
            .filter(|s| s.target_status == SeedTargetStatus::FailedToTarget)
            .count();
        let censored = seeds
            .iter()
            .filter(|s| s.target_status == SeedTargetStatus::BudgetExhaustedCensored)
            .count();
        let failed_upd = seeds
            .iter()
            .filter(|s| s.target_status == SeedTargetStatus::FailedUpdateOrRestore)
            .count();
        LearningCycleCohortSummary {
            cohort_id: cohort_id.into(),
            changed_factor: changed_factor.into(),
            data_task_checker_id: "rsi88-frozen-checker-v1".into(),
            trainable_params_label: "lora-rank-16-frozen".into(),
            optimizer_config: "adamw-lr1e-4-fixed".into(),
            hardware_topology: "single-host-contract-fixture".into(),
            finite_budget_ticks: 48,
            seeds_planned: planned,
            seeds_reached_target: reached,
            seeds_failed_to_target: failed_target,
            seeds_censored: censored,
            seeds_failed_update_or_restore: failed_upd,
            comparative_outcome: if failed_upd > 0 || failed_target > 0 {
                ComparativeOutcome::Inconclusive
            } else {
                ComparativeOutcome::NoImprovement
            },
            physical_time_to_quality_seconds: EvidenceValue::Unsupported {
                reason: "synthetic contract ticks cannot establish physical time-to-quality".into(),
            },
            seeds,
        }
    };

    let learning_cycle_cohorts = vec![
        summarize_cohort("rsi88-bf16-baseline", "baseline_precision_bf16", bf16_seeds),
        summarize_cohort(
            "rsi88-fp4-mixed-precision",
            "precision_recipe_fp4_only",
            fp4_seeds,
        ),
    ];

    // 5. Default-off Eunomia offline semantic exports reconciling 100% with exclusive partitions
    let sem_synthetic = export_offline_semantic_attribution(
        &synthetic_fixture_trace,
        EvidenceValue::Unknown {
            reason: "synthetic fixture carries no model token counter".into(),
        },
        EvidenceValue::Unknown {
            reason: "synthetic fixture carries no model token counter".into(),
        },
        EvidenceValue::Unknown {
            reason: "synthetic fixture carries no cache token counter".into(),
        },
        EvidenceValue::Unknown {
            reason: "no currency price basis in synthetic fixture".into(),
        },
        None,
    )?;
    let sem_owner_join = export_offline_semantic_attribution(
        &owner_adapter_joined_trace,
        EvidenceValue::Measured(2048),
        EvidenceValue::Measured(512),
        EvidenceValue::Measured(1024),
        EvidenceValue::Unknown {
            reason: "local self-hosted adapter has no declared currency price basis".into(),
        },
        None,
    )?;

    Ok(LifecycleAccountingSuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_live_runtime: EvidenceClass::UnavailableExternalRuntime,
        synthetic_fixture_trace,
        owner_adapter_joined_trace,
        edge_case_traces: vec![
            edge_dup_ooo,
            edge_missing_endpoint,
            edge_clock_discontinuity,
        ],
        learning_cycle_cohorts,
        semantic_exports: vec![sem_synthetic, sem_owner_join],
        wall_clock_throughput_tasks_per_sec: EvidenceValue::Unsupported {
            reason: "logical ticks never convert to physical seconds or accepted task throughput"
                .into(),
        },
        authority_disclaimer: "Lifecycle accounting classifies observations only; Kiln, Lattice, Molten, Inference Lab, Fabric Lab, and RSI Lab retain all execution, lifecycle, and promotion authority.".into(),
    })
}

impl LifecycleAccountingSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "schema",
                JsonValue::str("systems-lab.issue10.lifecycle-accounting.v1"),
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
                "synthetic_fixture_trace",
                self.synthetic_fixture_trace.to_json(),
            ),
            (
                "owner_adapter_joined_trace",
                self.owner_adapter_joined_trace.to_json(),
            ),
            (
                "edge_case_traces",
                JsonValue::Array(
                    self.edge_case_traces
                        .iter()
                        .map(ExclusivePartitionReport::to_json)
                        .collect(),
                ),
            ),
            (
                "learning_cycle_cohorts",
                JsonValue::Array(
                    self.learning_cycle_cohorts
                        .iter()
                        .map(LearningCycleCohortSummary::to_json)
                        .collect(),
                ),
            ),
            (
                "semantic_exports",
                JsonValue::Array(
                    self.semantic_exports
                        .iter()
                        .map(SemanticAttributionExport::to_json)
                        .collect(),
                ),
            ),
            (
                "wall_clock_throughput_tasks_per_sec",
                self.wall_clock_throughput_tasks_per_sec.to_json(),
            ),
            (
                "authority_disclaimer",
                JsonValue::str(&self.authority_disclaimer),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #10: Exclusive Lifecycle Accounting, Learning-Cycle Profile & Semantic Attribution\n\n\
             - **Evidence class**: `bounded_contract_harness` / `synthetic_ticks` / `replayed_observations`\n\
             - **External live physical trace**: `unavailable_external_runtime`\n\
             - **Priority policy**: `exclusive-priority-policy.v1` (`UnknownCoverage > Recovery > Cleanup > Checking > Execution > Preparation > QueueWait > IdleOther`)\n\
             - **Wall-clock throughput**: `unsupported` (logical ticks never convert to physical seconds)\n\n\
             ## Exclusive Partition Conservation\n\n\
             | Trace | Class | Elapsed | Exclusive sum | Conserved | Unknown | Overlapping span sum | Complete claim allowed |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for trace in std::iter::once(&self.synthetic_fixture_trace)
            .chain(std::iter::once(&self.owner_adapter_joined_trace))
            .chain(self.edge_case_traces.iter())
        {
            let unknown = *trace
                .exclusive_durations_ticks
                .get(&ExclusiveCategory::UnknownCoverage)
                .unwrap_or(&0);
            let overlap_sum: u64 = trace.overlapping_raw_span_totals_ticks.values().sum();
            writeln!(
                out,
                "| `{}` | `{}` | {} | {} | {} | {} | {} | {} |",
                trace.trace_id,
                trace.evidence_class.as_str(),
                trace.declared_elapsed_ticks,
                trace.exclusive_sum_ticks,
                trace.conservation_verified,
                unknown,
                overlap_sum,
                trace.complete_accounting_claim_allowed
            )
            .expect("String write");
        }
        out.push_str(
            "\n## Low-Precision Learning-Cycle Profile (RSI #88)\n\n\
             | Cohort | Changed factor | Reached/Planned | Failed-to-target | Censored | Failed update/restore | Outcome |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for cohort in &self.learning_cycle_cohorts {
            writeln!(
                out,
                "| `{}` | `{}` | {}/{} | {} | {} | {} | `{}` |",
                cohort.cohort_id,
                cohort.changed_factor,
                cohort.seeds_reached_target,
                cohort.seeds_planned,
                cohort.seeds_failed_to_target,
                cohort.seeds_censored,
                cohort.seeds_failed_update_or_restore,
                cohort.comparative_outcome.as_str()
            )
            .expect("String write");
        }
        out.push_str(
            "\n## Optional Default-Off Offline Semantic Attribution (Eunomia)\n\n\
             | Source trace | Default off | Folded sum | Source exclusive sum | Reconciles | Unclassified ticks | Separate overlap sum |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for sem in &self.semantic_exports {
            writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} | {} |",
                sem.source_trace_id,
                !sem.enabled_by_default,
                sem.folded_total_ticks,
                sem.source_exclusive_total_ticks,
                sem.reconciles_with_exclusive_partition,
                sem.unclassified_ticks,
                sem.overlapping_span_total_ticks_separate
            )
            .expect("String write");
        }
        out
    }
}
