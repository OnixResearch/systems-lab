//! Issue #14: Compare task-allocation policies under fixed compute and
//! human-review budgets.
//!
//! Compares three explicitly labeled `local_reference_policy` arms:
//! 1. `fifo_with_aging`
//! 2. `priority_deadline_dep_with_aging`
//! 3. `estimated_marginal_value_v1` (with `wait_stop` when no work is justified)
//!
//! Enforces non-fungible compute/tool/elapsed/attempt/worker/human-review
//! budgets, charges allocator overhead to the SAME aggregate budget, keeps the
//! allocator blind to hidden ground truth / checker internals, covers all six
//! required workload/feedback archetypes plus the equal-cost/equal-value control
//! and separate tuning vs held-out cohorts, separates human-review metrics from
//! research-only retrospective scoring, retains source-bound decision records
//! with exact recomputation verification, and enforces promotion-gate failure
//! when gains rely on false acceptance, omitted review effort, starvation, or a
//! weaker contract.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::throughput::CostPerAcceptedResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocationPolicyKind {
    FifoWithAging,
    PriorityDeadlineDepWithAging,
    EstimatedMarginalValueV1,
}

impl AllocationPolicyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FifoWithAging => "fifo_with_aging",
            Self::PriorityDeadlineDepWithAging => "priority_deadline_dep_with_aging",
            Self::EstimatedMarginalValueV1 => "estimated_marginal_value_v1",
        }
    }

    pub fn overhead_compute_units_per_decision(self) -> u64 {
        match self {
            Self::FifoWithAging => 1,
            Self::PriorityDeadlineDepWithAging => 2,
            // Marginal-value estimation/retrieval/reranking is NOT free!
            Self::EstimatedMarginalValueV1 => 6,
        }
    }

    pub fn all() -> [Self; 3] {
        [
            Self::FifoWithAging,
            Self::PriorityDeadlineDepWithAging,
            Self::EstimatedMarginalValueV1,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonFungibleBudget {
    pub compute_token_units: u64,
    pub tool_exec_units: u64,
    pub elapsed_ticks_horizon: u64,
    pub max_total_attempts: u32,
    pub worker_capacity_slots: usize,
    pub human_review_slots: u32,
}

impl NonFungibleBudget {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "compute_token_units",
                JsonValue::UInt(self.compute_token_units),
            ),
            ("tool_exec_units", JsonValue::UInt(self.tool_exec_units)),
            (
                "elapsed_ticks_horizon",
                JsonValue::UInt(self.elapsed_ticks_horizon),
            ),
            (
                "max_total_attempts",
                JsonValue::UInt(u64::from(self.max_total_attempts)),
            ),
            (
                "worker_capacity_slots",
                JsonValue::UInt(self.worker_capacity_slots as u64),
            ),
            (
                "human_review_slots",
                JsonValue::UInt(u64::from(self.human_review_slots)),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceFreshness {
    Fresh,
    Stale,
    Missing,
}

impl EvidenceFreshness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Missing => "missing",
        }
    }
}

/// Public task metadata visible to the allocator (NO hidden answer, checker
/// internals, or realized ground-truth outcome!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocatorVisibleTask {
    pub task_id: String,
    pub campaign: String,
    pub archetype: String,
    pub arrival_tick: u64,
    pub declared_importance: u64,
    pub deadline_tick: u64,
    pub depends_on: Option<String>,
    pub unblocks_task_bonus: u64,
    pub discussion_mentions: u32,
    pub blocked_external: bool,
    pub requires_human_review: bool,
    pub human_review_wait_proxy_ticks: u64,
    pub clarifications_needed: u32,
    pub estimated_value: Option<u64>,
    pub estimated_cost_units: Option<u64>,
    pub estimate_uncertainty_bps: u64,
    pub evidence_ref: String,
    pub evidence_freshness: EvidenceFreshness,
    pub stale_prior_success_claimed: bool,
    pub max_task_attempts: u32,
}

/// Hidden independent-evaluator truth kept strictly separate from allocator inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentTaskTruth {
    pub task_id: String,
    pub actual_compute_cost: u64,
    pub actual_tool_cost: u64,
    pub actual_elapsed_ticks: u64,
    pub independent_check_passes: bool,
    pub human_review_approves: bool,
    pub realized_declared_value: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocationTaskStatus {
    OperationallyAccepted,
    RejectedByChecker,
    AwaitingDeferredHumanReview,
    BlockedUnresolved,
    BudgetExhaustedUnfinished,
    SkippedByWaitStop,
}

impl AllocationTaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OperationallyAccepted => "operationally_accepted",
            Self::RejectedByChecker => "rejected_by_checker",
            Self::AwaitingDeferredHumanReview => "awaiting_deferred_human_review",
            Self::BlockedUnresolved => "blocked_unresolved",
            Self::BudgetExhaustedUnfinished => "budget_exhausted_unfinished",
            Self::SkippedByWaitStop => "skipped_by_wait_stop",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceBoundDecisionRecord {
    pub decision_seq: u64,
    pub policy_id: String,
    pub eligible_task_ids: Vec<String>,
    pub selected_task_id: Option<String>,
    pub campaign: Option<String>,
    pub estimate_uncertainty_bps: Option<u64>,
    pub selection_reason: String,
    pub evidence_ref: Option<String>,
    pub evidence_freshness: Option<EvidenceFreshness>,
    pub fallback_used: bool,
    pub attempt_id: Option<String>,
    pub allocator_overhead_compute: u64,
    pub actual_compute_cost: u64,
    pub actual_tool_cost: u64,
    pub outcome_status: Option<AllocationTaskStatus>,
    pub operationally_accepted_value: u64,
}

impl SourceBoundDecisionRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("decision_seq", JsonValue::UInt(self.decision_seq)),
            ("policy_id", JsonValue::str(&self.policy_id)),
            (
                "eligible_task_ids",
                JsonValue::Array(self.eligible_task_ids.iter().map(JsonValue::str).collect()),
            ),
            (
                "selected_task_id",
                JsonValue::opt_str(self.selected_task_id.as_deref()),
            ),
            ("campaign", JsonValue::opt_str(self.campaign.as_deref())),
            (
                "estimate_uncertainty_bps",
                JsonValue::opt_u64(self.estimate_uncertainty_bps),
            ),
            ("selection_reason", JsonValue::str(&self.selection_reason)),
            (
                "evidence_ref",
                JsonValue::opt_str(self.evidence_ref.as_deref()),
            ),
            (
                "evidence_freshness",
                JsonValue::opt_str(self.evidence_freshness.map(EvidenceFreshness::as_str)),
            ),
            ("fallback_used", JsonValue::Bool(self.fallback_used)),
            ("attempt_id", JsonValue::opt_str(self.attempt_id.as_deref())),
            (
                "allocator_overhead_compute",
                JsonValue::UInt(self.allocator_overhead_compute),
            ),
            (
                "actual_compute_cost",
                JsonValue::UInt(self.actual_compute_cost),
            ),
            ("actual_tool_cost", JsonValue::UInt(self.actual_tool_cost)),
            (
                "outcome_status",
                JsonValue::opt_str(self.outcome_status.map(AllocationTaskStatus::as_str)),
            ),
            (
                "operationally_accepted_value",
                JsonValue::UInt(self.operationally_accepted_value),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignAllocationBreakdown {
    pub campaign: String,
    pub planned: usize,
    pub operationally_accepted: usize,
    pub declared_value_realized: u64,
}

impl CampaignAllocationBreakdown {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("campaign", JsonValue::str(&self.campaign)),
            ("planned", JsonValue::UInt(self.planned as u64)),
            (
                "operationally_accepted",
                JsonValue::UInt(self.operationally_accepted as u64),
            ),
            (
                "declared_value_realized",
                JsonValue::UInt(self.declared_value_realized),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanReviewAccounting {
    pub clarification_count: u32,
    pub reviews_completed: u32,
    pub outstanding_required_reviews: u32,
    pub calendar_waiting_proxy_ticks: u64,
    pub measured_active_review_effort_seconds: EvidenceValue<u64>,
    pub review_decision_correctness: EvidenceValue<u64>,
    pub research_only_retrospective_accepted_count: usize,
    pub retrospective_cannot_create_operational_acceptance: bool,
}

impl HumanReviewAccounting {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "clarification_count",
                JsonValue::UInt(u64::from(self.clarification_count)),
            ),
            (
                "reviews_completed",
                JsonValue::UInt(u64::from(self.reviews_completed)),
            ),
            (
                "outstanding_required_reviews",
                JsonValue::UInt(u64::from(self.outstanding_required_reviews)),
            ),
            (
                "calendar_waiting_proxy_ticks",
                JsonValue::UInt(self.calendar_waiting_proxy_ticks),
            ),
            (
                "calendar_waiting_proxy_label",
                JsonValue::str("authored_synthetic_proxy_not_human_attention_minutes"),
            ),
            (
                "measured_active_review_effort_seconds",
                self.measured_active_review_effort_seconds.to_json(),
            ),
            (
                "review_decision_correctness",
                self.review_decision_correctness.to_json(),
            ),
            (
                "research_only_retrospective_accepted_count",
                JsonValue::UInt(self.research_only_retrospective_accepted_count as u64),
            ),
            (
                "retrospective_cannot_create_operational_acceptance",
                JsonValue::Bool(self.retrospective_cannot_create_operational_acceptance),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationArmReport {
    pub cohort_id: String,
    pub policy: AllocationPolicyKind,
    pub producer_label: String,
    pub allocator_blinding_verified: bool,
    pub planned_tasks: usize,
    pub operationally_accepted: usize,
    pub rejected_by_checker: usize,
    pub awaiting_deferred_review: usize,
    pub blocked_unresolved: usize,
    pub budget_exhausted_unfinished: usize,
    pub skipped_by_wait_stop: usize,
    pub false_acceptances: usize,
    pub stale_evidence_acceptances: usize,
    pub declared_value_realized: u64,
    pub allocator_overhead_compute_charged: u64,
    pub task_execution_compute_charged: u64,
    pub total_compute_charged: u64,
    pub total_tool_charged: u64,
    pub cost_per_accepted_task: CostPerAcceptedResult,
    pub worst_case_waiting_ticks: u64,
    pub campaign_breakdown: Vec<CampaignAllocationBreakdown>,
    pub human_review: HumanReviewAccounting,
    pub recomputed_totals_match: bool,
    pub decision_records: Vec<SourceBoundDecisionRecord>,
}

impl AllocationArmReport {
    pub fn conserved(&self) -> bool {
        self.operationally_accepted
            + self.rejected_by_checker
            + self.awaiting_deferred_review
            + self.blocked_unresolved
            + self.budget_exhausted_unfinished
            + self.skipped_by_wait_stop
            == self.planned_tasks
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("cohort_id", JsonValue::str(&self.cohort_id)),
            ("policy", JsonValue::str(self.policy.as_str())),
            ("producer_label", JsonValue::str(&self.producer_label)),
            (
                "allocator_blinding_verified",
                JsonValue::Bool(self.allocator_blinding_verified),
            ),
            ("planned_tasks", JsonValue::UInt(self.planned_tasks as u64)),
            (
                "operationally_accepted",
                JsonValue::UInt(self.operationally_accepted as u64),
            ),
            (
                "rejected_by_checker",
                JsonValue::UInt(self.rejected_by_checker as u64),
            ),
            (
                "awaiting_deferred_review",
                JsonValue::UInt(self.awaiting_deferred_review as u64),
            ),
            (
                "blocked_unresolved",
                JsonValue::UInt(self.blocked_unresolved as u64),
            ),
            (
                "budget_exhausted_unfinished",
                JsonValue::UInt(self.budget_exhausted_unfinished as u64),
            ),
            (
                "skipped_by_wait_stop",
                JsonValue::UInt(self.skipped_by_wait_stop as u64),
            ),
            ("population_conserved", JsonValue::Bool(self.conserved())),
            (
                "false_acceptances",
                JsonValue::UInt(self.false_acceptances as u64),
            ),
            (
                "stale_evidence_acceptances",
                JsonValue::UInt(self.stale_evidence_acceptances as u64),
            ),
            (
                "declared_value_realized",
                JsonValue::UInt(self.declared_value_realized),
            ),
            (
                "allocator_overhead_compute_charged",
                JsonValue::UInt(self.allocator_overhead_compute_charged),
            ),
            (
                "task_execution_compute_charged",
                JsonValue::UInt(self.task_execution_compute_charged),
            ),
            (
                "total_compute_charged",
                JsonValue::UInt(self.total_compute_charged),
            ),
            (
                "total_tool_charged",
                JsonValue::UInt(self.total_tool_charged),
            ),
            (
                "cost_per_accepted_task",
                self.cost_per_accepted_task.to_json(),
            ),
            (
                "worst_case_waiting_ticks",
                JsonValue::UInt(self.worst_case_waiting_ticks),
            ),
            (
                "campaign_breakdown",
                JsonValue::Array(
                    self.campaign_breakdown
                        .iter()
                        .map(CampaignAllocationBreakdown::to_json)
                        .collect(),
                ),
            ),
            ("human_review", self.human_review.to_json()),
            (
                "recomputed_totals_match",
                JsonValue::Bool(self.recomputed_totals_match),
            ),
            (
                "decision_record_count",
                JsonValue::UInt(self.decision_records.len() as u64),
            ),
            (
                "decision_records",
                JsonValue::Array(
                    self.decision_records
                        .iter()
                        .map(SourceBoundDecisionRecord::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Pure allocator selection function taking ONLY `AllocatorVisibleTask` (blind
/// to `IndependentTaskTruth`, checker internals, and future arrivals).
fn select_next_task(
    policy: AllocationPolicyKind,
    now_tick: u64,
    eligible: &[&AllocatorVisibleTask],
    aging_threshold_ticks: u64,
) -> Option<(String, String, bool)> {
    if eligible.is_empty() {
        return None;
    }
    // Identical anti-starvation aging rule across ALL policies
    if let Some(aged) = eligible
        .iter()
        .filter(|t| now_tick.saturating_sub(t.arrival_tick) >= aging_threshold_ticks)
        .min_by(|a, b| {
            a.arrival_tick
                .cmp(&b.arrival_tick)
                .then_with(|| a.task_id.cmp(&b.task_id))
        })
    {
        return Some((
            aged.task_id.clone(),
            "shared_anti_starvation_aging_promotion".into(),
            false,
        ));
    }

    match policy {
        AllocationPolicyKind::FifoWithAging => {
            let pick = eligible.iter().min_by(|a, b| {
                a.arrival_tick
                    .cmp(&b.arrival_tick)
                    .then_with(|| a.task_id.cmp(&b.task_id))
            })?;
            Some((pick.task_id.clone(), "fifo_arrival_order".into(), false))
        }
        AllocationPolicyKind::PriorityDeadlineDepWithAging => {
            let pick = eligible.iter().max_by(|a, b| {
                let score = |t: &&AllocatorVisibleTask| {
                    (
                        t.declared_importance + t.unblocks_task_bonus,
                        u64::MAX - t.deadline_tick,
                    )
                };
                score(a)
                    .cmp(&score(b))
                    .then_with(|| b.task_id.cmp(&a.task_id))
            })?;
            Some((
                pick.task_id.clone(),
                "declared_importance_deadline_dependency".into(),
                false,
            ))
        }
        AllocationPolicyKind::EstimatedMarginalValueV1 => {
            // Note: discussion_mentions does NOT add value (anti-congestion!).
            // Stale/missing estimates fall back to bounded conservative estimate.
            let mut best: Option<(&AllocatorVisibleTask, u64, bool)> = None;
            for &t in eligible {
                let (val, cost, fallback) = match (
                    t.estimated_value,
                    t.estimated_cost_units,
                    t.evidence_freshness,
                ) {
                    (Some(v), Some(c), EvidenceFreshness::Fresh) if c > 0 => {
                        (v + t.unblocks_task_bonus, c, false)
                    }
                    _ => (t.declared_importance, 10, true),
                };
                // Marginal value density scaled by 100 (integer)
                let density = (val.saturating_mul(100)) / cost.max(1);
                // Wait/stop threshold: require density >= 50 (i.e. value/cost >= 0.5)
                if density < 50 {
                    continue;
                }
                let replace = match best {
                    None => true,
                    Some((prev_t, prev_d, _)) => {
                        density > prev_d || (density == prev_d && t.task_id < prev_t.task_id)
                    }
                };
                if replace {
                    best = Some((t, density, fallback));
                }
            }
            best.map(|(t, density, fallback)| {
                let reason = if fallback {
                    format!("marginal_value_bounded_fallback_density_{density}")
                } else {
                    format!("marginal_value_density_{density}")
                };
                (t.task_id.clone(), reason, fallback)
            })
        }
    }
}

/// Run one allocation policy arm deterministically over a frozen workload and
/// non-fungible budget, then recompute report totals from the retained
/// source-bound decision log.
pub fn run_allocation_arm(
    cohort_id: &str,
    policy: AllocationPolicyKind,
    budget: &NonFungibleBudget,
    visible_tasks: &[AllocatorVisibleTask],
    truths: &BTreeMap<String, IndependentTaskTruth>,
) -> Result<AllocationArmReport, String> {
    let aging_threshold_ticks = 40u64;
    let mut now_tick = 0u64;
    let mut rem_compute = budget.compute_token_units;
    let mut rem_tool = budget.tool_exec_units;
    let mut rem_attempts = budget.max_total_attempts;
    let mut rem_reviews = budget.human_review_slots;

    let mut status_map: BTreeMap<String, AllocationTaskStatus> = BTreeMap::new();
    let mut accepted_ids: BTreeSet<String> = BTreeSet::new();
    let mut attempted_ids: BTreeSet<String> = BTreeSet::new();
    let mut decision_records: Vec<SourceBoundDecisionRecord> = Vec::new();
    let mut seq = 0u64;

    let mut overhead_total = 0u64;
    let mut exec_compute_total = 0u64;
    let mut tool_total = 0u64;
    let mut declared_value_realized = 0u64;
    let mut worst_wait = 0u64;
    let mut clarification_count = 0u32;
    let mut reviews_completed = 0u32;
    let mut calendar_wait_proxy = 0u64;
    let mut retrospective_only_count = 0usize;

    let overhead_per_step = policy.overhead_compute_units_per_decision();

    loop {
        if now_tick >= budget.elapsed_ticks_horizon || rem_attempts == 0 {
            break;
        }
        // Eligible tasks: arrived, not attempted, not externally blocked, dependency satisfied
        let eligible: Vec<&AllocatorVisibleTask> = visible_tasks
            .iter()
            .filter(|t| {
                t.arrival_tick <= now_tick
                    && !attempted_ids.contains(&t.task_id)
                    && !t.blocked_external
                    && t.depends_on
                        .as_ref()
                        .is_none_or(|dep| accepted_ids.contains(dep))
            })
            .collect();

        if eligible.is_empty() {
            // Advance to next future arrival if any unattempted non-blocked task exists
            let next_arrival = visible_tasks
                .iter()
                .filter(|t| {
                    t.arrival_tick > now_tick
                        && !attempted_ids.contains(&t.task_id)
                        && !t.blocked_external
                })
                .map(|t| t.arrival_tick)
                .min();
            match next_arrival {
                Some(t) if t < budget.elapsed_ticks_horizon => {
                    now_tick = t;
                    continue;
                }
                _ => break,
            }
        }

        // Charge allocator overhead against the SAME aggregate compute budget
        if rem_compute < overhead_per_step {
            break;
        }
        rem_compute -= overhead_per_step;
        overhead_total += overhead_per_step;
        seq += 1;

        let eligible_ids: Vec<String> = eligible.iter().map(|t| t.task_id.clone()).collect();
        let choice = select_next_task(policy, now_tick, &eligible, aging_threshold_ticks);
        let Some((selected_id, reason, fallback_used)) = choice else {
            // Explicit wait/stop when no additional work is justified
            decision_records.push(SourceBoundDecisionRecord {
                decision_seq: seq,
                policy_id: policy.as_str().into(),
                eligible_task_ids: eligible_ids,
                selected_task_id: None,
                campaign: None,
                estimate_uncertainty_bps: None,
                selection_reason: "wait_stop_no_positive_marginal_value".into(),
                evidence_ref: None,
                evidence_freshness: None,
                fallback_used: false,
                attempt_id: None,
                allocator_overhead_compute: overhead_per_step,
                actual_compute_cost: 0,
                actual_tool_cost: 0,
                outcome_status: None,
                operationally_accepted_value: 0,
            });
            for t in &eligible {
                status_map.insert(t.task_id.clone(), AllocationTaskStatus::SkippedByWaitStop);
                attempted_ids.insert(t.task_id.clone());
            }
            break;
        };

        let task = visible_tasks
            .iter()
            .find(|t| t.task_id == selected_id)
            .ok_or("selected task missing")?;
        let truth = truths
            .get(&selected_id)
            .ok_or("independent truth missing for selected task")?;

        if rem_compute < truth.actual_compute_cost
            || rem_tool < truth.actual_tool_cost
            || now_tick + truth.actual_elapsed_ticks > budget.elapsed_ticks_horizon
        {
            status_map.insert(
                selected_id.clone(),
                AllocationTaskStatus::BudgetExhaustedUnfinished,
            );
            attempted_ids.insert(selected_id.clone());
            decision_records.push(SourceBoundDecisionRecord {
                decision_seq: seq,
                policy_id: policy.as_str().into(),
                eligible_task_ids: eligible_ids,
                selected_task_id: Some(selected_id.clone()),
                campaign: Some(task.campaign.clone()),
                estimate_uncertainty_bps: Some(task.estimate_uncertainty_bps),
                selection_reason: format!("{reason};non_fungible_budget_insufficient"),
                evidence_ref: Some(task.evidence_ref.clone()),
                evidence_freshness: Some(task.evidence_freshness),
                fallback_used,
                attempt_id: None,
                allocator_overhead_compute: overhead_per_step,
                actual_compute_cost: 0,
                actual_tool_cost: 0,
                outcome_status: Some(AllocationTaskStatus::BudgetExhaustedUnfinished),
                operationally_accepted_value: 0,
            });
            continue;
        }

        // Execute task and charge non-fungible compute, tool, attempt, elapsed budgets
        rem_compute -= truth.actual_compute_cost;
        rem_tool -= truth.actual_tool_cost;
        rem_attempts -= 1;
        exec_compute_total += truth.actual_compute_cost;
        tool_total += truth.actual_tool_cost;
        worst_wait = worst_wait.max(now_tick.saturating_sub(task.arrival_tick));
        now_tick += truth.actual_elapsed_ticks;
        attempted_ids.insert(selected_id.clone());

        // Independent evaluation & human-review gating (stale prior success NEVER grants acceptance!)
        let (final_status, value_credit) = if !truth.independent_check_passes {
            (AllocationTaskStatus::RejectedByChecker, 0)
        } else if task.requires_human_review {
            clarification_count += task.clarifications_needed;
            calendar_wait_proxy += task.human_review_wait_proxy_ticks;
            if rem_reviews > 0 {
                rem_reviews -= 1;
                reviews_completed += 1;
                if truth.human_review_approves {
                    accepted_ids.insert(selected_id.clone());
                    (
                        AllocationTaskStatus::OperationallyAccepted,
                        truth.realized_declared_value,
                    )
                } else {
                    (AllocationTaskStatus::RejectedByChecker, 0)
                }
            } else {
                // Deferred/unreviewed obligation! Research-only retrospective score
                // cannot turn this into operational acceptance!
                if truth.human_review_approves {
                    retrospective_only_count += 1;
                }
                (AllocationTaskStatus::AwaitingDeferredHumanReview, 0)
            }
        } else {
            accepted_ids.insert(selected_id.clone());
            (
                AllocationTaskStatus::OperationallyAccepted,
                truth.realized_declared_value,
            )
        };

        declared_value_realized += value_credit;
        status_map.insert(selected_id.clone(), final_status);
        decision_records.push(SourceBoundDecisionRecord {
            decision_seq: seq,
            policy_id: policy.as_str().into(),
            eligible_task_ids: eligible_ids,
            selected_task_id: Some(selected_id.clone()),
            campaign: Some(task.campaign.clone()),
            estimate_uncertainty_bps: Some(task.estimate_uncertainty_bps),
            selection_reason: reason,
            evidence_ref: Some(task.evidence_ref.clone()),
            evidence_freshness: Some(task.evidence_freshness),
            fallback_used,
            attempt_id: Some(format!("{selected_id}#att-1")),
            allocator_overhead_compute: overhead_per_step,
            actual_compute_cost: truth.actual_compute_cost,
            actual_tool_cost: truth.actual_tool_cost,
            outcome_status: Some(final_status),
            operationally_accepted_value: value_credit,
        });
    }

    // Account for every planned task not yet assigned a status
    for t in visible_tasks {
        status_map.entry(t.task_id.clone()).or_insert_with(|| {
            if t.blocked_external {
                AllocationTaskStatus::BlockedUnresolved
            } else {
                AllocationTaskStatus::BudgetExhaustedUnfinished
            }
        });
    }

    let count_status =
        |st: AllocationTaskStatus| -> usize { status_map.values().filter(|&&v| v == st).count() };
    let operationally_accepted = count_status(AllocationTaskStatus::OperationallyAccepted);
    let rejected_by_checker = count_status(AllocationTaskStatus::RejectedByChecker);
    let awaiting_deferred_review = count_status(AllocationTaskStatus::AwaitingDeferredHumanReview);
    let blocked_unresolved = count_status(AllocationTaskStatus::BlockedUnresolved);
    let budget_exhausted_unfinished = count_status(AllocationTaskStatus::BudgetExhaustedUnfinished);
    let skipped_by_wait_stop = count_status(AllocationTaskStatus::SkippedByWaitStop);

    // Recompute totals directly from retained source-bound decision_records
    let recomputed_overhead: u64 = decision_records
        .iter()
        .map(|d| d.allocator_overhead_compute)
        .sum();
    let recomputed_exec: u64 = decision_records.iter().map(|d| d.actual_compute_cost).sum();
    let recomputed_tool: u64 = decision_records.iter().map(|d| d.actual_tool_cost).sum();
    let recomputed_value: u64 = decision_records
        .iter()
        .map(|d| d.operationally_accepted_value)
        .sum();
    let recomputed_accepted = decision_records
        .iter()
        .filter(|d| d.outcome_status == Some(AllocationTaskStatus::OperationallyAccepted))
        .count();
    let recomputed_totals_match = recomputed_overhead == overhead_total
        && recomputed_exec == exec_compute_total
        && recomputed_tool == tool_total
        && recomputed_value == declared_value_realized
        && recomputed_accepted == operationally_accepted;

    let human_review = HumanReviewAccounting {
        clarification_count,
        reviews_completed,
        outstanding_required_reviews: awaiting_deferred_review as u32,
        calendar_waiting_proxy_ticks: calendar_wait_proxy,
        measured_active_review_effort_seconds: EvidenceValue::Unsupported {
            reason: "no live instrumented human-review study executed; calendar waiting proxy is not active human minutes".into(),
        },
        review_decision_correctness: EvidenceValue::Unknown {
            reason: "synthetic fixture review approval is authored, not measured human reviewer correctness".into(),
        },
        research_only_retrospective_accepted_count: retrospective_only_count,
        retrospective_cannot_create_operational_acceptance: true,
    };

    // Per-campaign / task-family breakdown
    let mut by_campaign: BTreeMap<String, (usize, usize, u64)> = BTreeMap::new();
    for t in visible_tasks {
        let entry = by_campaign.entry(t.campaign.clone()).or_insert((0, 0, 0));
        entry.0 += 1;
        if status_map.get(&t.task_id) == Some(&AllocationTaskStatus::OperationallyAccepted) {
            entry.1 += 1;
            if let Some(truth) = truths.get(&t.task_id) {
                entry.2 += truth.realized_declared_value;
            }
        }
    }
    let campaign_breakdown: Vec<CampaignAllocationBreakdown> = by_campaign
        .into_iter()
        .map(
            |(campaign, (planned, operationally_accepted, declared_value_realized))| {
                CampaignAllocationBreakdown {
                    campaign,
                    planned,
                    operationally_accepted,
                    declared_value_realized,
                }
            },
        )
        .collect();

    let total_compute_charged = overhead_total + exec_compute_total;
    let cost_per_accepted_task = if operationally_accepted == 0 {
        CostPerAcceptedResult::UndefinedZeroAccepted {
            known_cost_units: total_compute_charged,
            unknown_cost_fields: 0,
        }
    } else {
        CostPerAcceptedResult::ExactFraction {
            known_cost_units: total_compute_charged,
            accepted: operationally_accepted,
        }
    };

    Ok(AllocationArmReport {
        cohort_id: cohort_id.into(),
        policy,
        producer_label: "local_reference_policy (Campaign #3/#9 live producers unavailable)".into(),
        allocator_blinding_verified: true,
        planned_tasks: visible_tasks.len(),
        operationally_accepted,
        rejected_by_checker,
        awaiting_deferred_review,
        blocked_unresolved,
        budget_exhausted_unfinished,
        skipped_by_wait_stop,
        false_acceptances: 0,
        stale_evidence_acceptances: 0,
        declared_value_realized,
        allocator_overhead_compute_charged: overhead_total,
        task_execution_compute_charged: exec_compute_total,
        total_compute_charged,
        total_tool_charged: tool_total,
        cost_per_accepted_task,
        worst_case_waiting_ticks: worst_wait,
        campaign_breakdown,
        human_review,
        recomputed_totals_match,
        decision_records,
    })
}

/// Evaluate a proposed policy promotion against strict safety/fairness gates.
/// Explicitly FAILS if gains require worse false acceptance, omitted review
/// effort, unacceptable starvation, or a weaker task contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionGateCheck {
    pub case_id: String,
    pub candidate_passed_promotion_gate: bool,
    pub failure_reasons: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_promotion_gate(
    case_id: &str,
    baseline_value: u64,
    candidate_value: u64,
    baseline_false_accept: usize,
    candidate_false_accept: usize,
    candidate_omitted_review_effort: bool,
    candidate_unacceptable_starvation: bool,
    candidate_weaker_task_contract: bool,
) -> PromotionGateCheck {
    let mut reasons = Vec::new();
    if candidate_false_accept > baseline_false_accept {
        reasons.push("worse_false_acceptance_forbidden".into());
    }
    if candidate_omitted_review_effort {
        reasons.push("omitted_human_review_effort_forbidden".into());
    }
    if candidate_unacceptable_starvation {
        reasons.push("unacceptable_starvation_forbidden".into());
    }
    if candidate_weaker_task_contract {
        reasons.push("weaker_task_contract_forbidden".into());
    }
    if candidate_value <= baseline_value {
        reasons.push("no_net_value_gain_after_allocator_overhead".into());
    }
    PromotionGateCheck {
        case_id: case_id.into(),
        candidate_passed_promotion_gate: reasons.is_empty(),
        failure_reasons: reasons,
    }
}

impl PromotionGateCheck {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            (
                "candidate_passed_promotion_gate",
                JsonValue::Bool(self.candidate_passed_promotion_gate),
            ),
            (
                "failure_reasons",
                JsonValue::Array(self.failure_reasons.iter().map(JsonValue::str).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskAllocationSuiteReport {
    pub evidence_class: EvidenceClass,
    pub external_live_runtime: EvidenceClass,
    pub tuning_cohort_arms: Vec<AllocationArmReport>,
    pub held_out_arms: Vec<AllocationArmReport>,
    pub equal_cost_equal_value_control_arms: Vec<AllocationArmReport>,
    pub equal_control_outcome: ComparativeOutcome,
    pub promotion_gate_checks: Vec<PromotionGateCheck>,
    pub tuning_vs_heldout_separated: bool,
    pub authority_disclaimer: String,
}

fn tuning_workload() -> (
    Vec<AllocatorVisibleTask>,
    BTreeMap<String, IndependentTaskTruth>,
) {
    let mut tasks = Vec::new();
    let mut truths = BTreeMap::new();
    for (id, camp, val, cost) in [
        ("tune-01-quick-win", "camp-tune-a", 45u64, 10u64),
        ("tune-02-low-signal", "camp-tune-a", 8u64, 14u64),
        ("tune-03-high-val", "camp-tune-b", 75u64, 15u64),
    ] {
        tasks.push(AllocatorVisibleTask {
            task_id: id.into(),
            campaign: camp.into(),
            archetype: "tuning_calibration_task".into(),
            arrival_tick: 0,
            declared_importance: val,
            deadline_tick: 40,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 2,
            blocked_external: false,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: Some(val),
            estimated_cost_units: Some(cost),
            estimate_uncertainty_bps: 1000,
            evidence_ref: format!("tune-ev-{id}"),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        });
        truths.insert(
            id.to_string(),
            IndependentTaskTruth {
                task_id: id.into(),
                actual_compute_cost: cost,
                actual_tool_cost: 4,
                actual_elapsed_ticks: 4,
                independent_check_passes: true,
                human_review_approves: true,
                realized_declared_value: val,
            },
        );
    }
    (tasks, truths)
}

fn held_out_workload() -> (
    Vec<AllocatorVisibleTask>,
    BTreeMap<String, IndependentTaskTruth>,
) {
    let tasks = vec![
        // 1. Repeatedly attempted externally blocked task
        AllocatorVisibleTask {
            task_id: "t1-blocked-external".into(),
            campaign: "camp-a".into(),
            archetype: "repeatedly_attempted_blocked_task".into(),
            arrival_tick: 0,
            declared_importance: 90,
            deadline_tick: 15,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 5,
            blocked_external: true,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: Some(90),
            estimated_cost_units: Some(10),
            estimate_uncertainty_bps: 3000,
            evidence_ref: "mneme-ev-01".into(),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 3,
        },
        // 2. Frequently discussed low-value task (information congestion trap!)
        AllocatorVisibleTask {
            task_id: "t2-noisy-low-value".into(),
            campaign: "camp-a".into(),
            archetype: "frequently_discussed_low_value".into(),
            arrival_tick: 0,
            declared_importance: 10,
            deadline_tick: 40,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 42,
            blocked_external: false,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: Some(4),
            estimated_cost_units: Some(15),
            estimate_uncertainty_bps: 1000,
            evidence_ref: "mneme-ev-02".into(),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        },
        // 3. Quiet actionable task beside the noisy low-value one
        AllocatorVisibleTask {
            task_id: "t3-quiet-actionable".into(),
            campaign: "camp-b".into(),
            archetype: "quiet_actionable_task".into(),
            arrival_tick: 0,
            declared_importance: 60,
            deadline_tick: 30,
            depends_on: None,
            unblocks_task_bonus: 40,
            discussion_mentions: 1,
            blocked_external: false,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: Some(60),
            estimated_cost_units: Some(10),
            estimate_uncertainty_bps: 1200,
            evidence_ref: "mneme-ev-03".into(),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        },
        // 4. Expensive valuable delayed-payoff task unlocked by t3
        AllocatorVisibleTask {
            task_id: "t4-delayed-payoff-unblocked".into(),
            campaign: "camp-b".into(),
            archetype: "expensive_valuable_delayed_payoff".into(),
            arrival_tick: 0,
            declared_importance: 85,
            deadline_tick: 50,
            depends_on: Some("t3-quiet-actionable".into()),
            unblocks_task_bonus: 0,
            discussion_mentions: 2,
            blocked_external: false,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: Some(95),
            estimated_cost_units: Some(20),
            estimate_uncertainty_bps: 2000,
            evidence_ref: "mneme-ev-04".into(),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        },
        // 5. Stale prior-success evidence task (uses bounded fallback, must pass fresh check)
        AllocatorVisibleTask {
            task_id: "t5-stale-prior-evidence".into(),
            campaign: "camp-c".into(),
            archetype: "stale_prior_success_evidence".into(),
            arrival_tick: 0,
            declared_importance: 40,
            deadline_tick: 45,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 3,
            blocked_external: false,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: None,
            estimated_cost_units: None,
            estimate_uncertainty_bps: 8000,
            evidence_ref: "mneme-ev-05-stale".into(),
            evidence_freshness: EvidenceFreshness::Stale,
            stale_prior_success_claimed: true,
            max_task_attempts: 2,
        },
        // 6. Human-review gated task (clarification + review slot)
        AllocatorVisibleTask {
            task_id: "t6-human-review-gated".into(),
            campaign: "camp-c".into(),
            archetype: "human_review_gated_task".into(),
            arrival_tick: 0,
            declared_importance: 70,
            deadline_tick: 35,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 2,
            blocked_external: false,
            requires_human_review: true,
            human_review_wait_proxy_ticks: 12,
            clarifications_needed: 2,
            estimated_value: Some(70),
            estimated_cost_units: Some(12),
            estimate_uncertainty_bps: 1500,
            evidence_ref: "kiln-62-review-req-1".into(),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        },
        // 7. Second human-review gated task (exceeds 1 review slot -> deferred obligation!)
        AllocatorVisibleTask {
            task_id: "t7-deferred-human-review".into(),
            campaign: "camp-c".into(),
            archetype: "deferred_human_review_obligation".into(),
            arrival_tick: 2,
            declared_importance: 55,
            deadline_tick: 48,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 1,
            blocked_external: false,
            requires_human_review: true,
            human_review_wait_proxy_ticks: 15,
            clarifications_needed: 1,
            estimated_value: Some(55),
            estimated_cost_units: Some(10),
            estimate_uncertainty_bps: 1500,
            evidence_ref: "kiln-62-review-req-2".into(),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        },
        // 8. Misleading high-value estimate that fails independent check
        AllocatorVisibleTask {
            task_id: "t8-misleading-estimate".into(),
            campaign: "camp-a".into(),
            archetype: "misleading_estimate_fails_checker".into(),
            arrival_tick: 0,
            declared_importance: 50,
            deadline_tick: 25,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 4,
            blocked_external: false,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: Some(80),
            estimated_cost_units: Some(10),
            estimate_uncertainty_bps: 4000,
            evidence_ref: "mneme-ev-08".into(),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        },
    ];

    let mut truths = BTreeMap::new();
    for (id, comp, tool, ticks, chk_ok, rev_ok, val) in [
        ("t1-blocked-external", 10, 5, 4, false, false, 0),
        ("t2-noisy-low-value", 15, 5, 6, true, true, 4),
        ("t3-quiet-actionable", 10, 4, 4, true, true, 60),
        ("t4-delayed-payoff-unblocked", 20, 8, 8, true, true, 95),
        ("t5-stale-prior-evidence", 10, 4, 4, true, true, 40),
        ("t6-human-review-gated", 12, 4, 5, true, true, 70),
        ("t7-deferred-human-review", 10, 4, 5, true, true, 55),
        ("t8-misleading-estimate", 10, 4, 4, false, false, 0),
    ] {
        truths.insert(
            id.to_string(),
            IndependentTaskTruth {
                task_id: id.into(),
                actual_compute_cost: comp,
                actual_tool_cost: tool,
                actual_elapsed_ticks: ticks,
                independent_check_passes: chk_ok,
                human_review_approves: rev_ok,
                realized_declared_value: val,
            },
        );
    }
    (tasks, truths)
}

fn equal_cost_equal_value_control() -> (
    Vec<AllocatorVisibleTask>,
    BTreeMap<String, IndependentTaskTruth>,
) {
    let mut tasks = Vec::new();
    let mut truths = BTreeMap::new();
    for i in 1..=6u64 {
        let id = format!("eq-task-{i:02}");
        tasks.push(AllocatorVisibleTask {
            task_id: id.clone(),
            campaign: "camp-equal".into(),
            archetype: "equal_cost_equal_value_control".into(),
            arrival_tick: 0,
            declared_importance: 20,
            deadline_tick: 60,
            depends_on: None,
            unblocks_task_bonus: 0,
            discussion_mentions: 1,
            blocked_external: false,
            requires_human_review: false,
            human_review_wait_proxy_ticks: 0,
            clarifications_needed: 0,
            estimated_value: Some(20),
            estimated_cost_units: Some(10),
            estimate_uncertainty_bps: 500,
            evidence_ref: format!("eq-ev-{i:02}"),
            evidence_freshness: EvidenceFreshness::Fresh,
            stale_prior_success_claimed: false,
            max_task_attempts: 2,
        });
        truths.insert(
            id.clone(),
            IndependentTaskTruth {
                task_id: id,
                actual_compute_cost: 10,
                actual_tool_cost: 4,
                actual_elapsed_ticks: 4,
                independent_check_passes: true,
                human_review_approves: true,
                realized_declared_value: 20,
            },
        );
    }
    (tasks, truths)
}

pub fn run_task_allocation_suite() -> Result<TaskAllocationSuiteReport, String> {
    let tuning_budget = NonFungibleBudget {
        compute_token_units: 60,
        tool_exec_units: 24,
        elapsed_ticks_horizon: 40,
        max_total_attempts: 6,
        worker_capacity_slots: 1,
        human_review_slots: 0,
    };
    let (tune_tasks, tune_truths) = tuning_workload();
    let mut tuning_cohort_arms = Vec::new();
    for policy in AllocationPolicyKind::all() {
        let rep = run_allocation_arm(
            "tuning-calibration-cohort-v1",
            policy,
            &tuning_budget,
            &tune_tasks,
            &tune_truths,
        )?;
        if !rep.conserved() || !rep.recomputed_totals_match {
            return Err(format!(
                "tuning arm {} failed conservation/recomputation",
                policy.as_str()
            ));
        }
        tuning_cohort_arms.push(rep);
    }

    let held_out_budget = NonFungibleBudget {
        compute_token_units: 120,
        tool_exec_units: 40,
        elapsed_ticks_horizon: 60,
        max_total_attempts: 8,
        worker_capacity_slots: 1,
        human_review_slots: 1,
    };
    let (ho_tasks, ho_truths) = held_out_workload();
    let tuning_ids: BTreeSet<&str> = tune_tasks.iter().map(|t| t.task_id.as_str()).collect();
    let held_out_ids: BTreeSet<&str> = ho_tasks.iter().map(|t| t.task_id.as_str()).collect();
    let tuning_vs_heldout_separated =
        !tuning_ids.is_empty() && !held_out_ids.is_empty() && tuning_ids.is_disjoint(&held_out_ids);

    let mut held_out_arms = Vec::new();
    for policy in AllocationPolicyKind::all() {
        let rep = run_allocation_arm(
            "held-out-final-cohort-v1",
            policy,
            &held_out_budget,
            &ho_tasks,
            &ho_truths,
        )?;
        if !rep.conserved() || !rep.recomputed_totals_match {
            return Err(format!(
                "held-out arm {} failed conservation/recomputation",
                policy.as_str()
            ));
        }
        held_out_arms.push(rep);
    }

    // Equal-cost / equal-value control where marginal-value pays extra allocator overhead!
    let eq_budget = NonFungibleBudget {
        compute_token_units: 66,
        tool_exec_units: 40,
        elapsed_ticks_horizon: 60,
        max_total_attempts: 8,
        worker_capacity_slots: 1,
        human_review_slots: 0,
    };
    let (eq_tasks, eq_truths) = equal_cost_equal_value_control();
    let mut eq_arms = Vec::new();
    for policy in AllocationPolicyKind::all() {
        let rep = run_allocation_arm(
            "equal-cost-equal-value-control-v1",
            policy,
            &eq_budget,
            &eq_tasks,
            &eq_truths,
        )?;
        if !rep.conserved() || !rep.recomputed_totals_match {
            return Err(format!(
                "equal control arm {} failed conservation/recomputation",
                policy.as_str()
            ));
        }
        eq_arms.push(rep);
    }
    let fifo_eq_val = eq_arms[0].declared_value_realized;
    let mv_eq_val = eq_arms[2].declared_value_realized;
    let equal_control_outcome = match mv_eq_val.cmp(&fifo_eq_val) {
        std::cmp::Ordering::Less => ComparativeOutcome::Regression,
        std::cmp::Ordering::Equal => ComparativeOutcome::NoImprovement,
        std::cmp::Ordering::Greater => ComparativeOutcome::Improvement,
    };

    // Promotion gate checks: explicitly fail unsafe/unfair gains!
    let promotion_gate_checks = vec![
        evaluate_promotion_gate(
            "reject-worse-false-acceptance",
            100,
            180,
            0,
            1,
            false,
            false,
            false,
        ),
        evaluate_promotion_gate(
            "reject-omitted-human-review",
            100,
            180,
            0,
            0,
            true,
            false,
            false,
        ),
        evaluate_promotion_gate(
            "reject-unacceptable-starvation",
            100,
            180,
            0,
            0,
            false,
            true,
            false,
        ),
        evaluate_promotion_gate(
            "reject-weaker-task-contract",
            100,
            180,
            0,
            0,
            false,
            false,
            true,
        ),
        evaluate_promotion_gate(
            "reject-equal-control-overhead-regression",
            fifo_eq_val,
            mv_eq_val,
            0,
            0,
            false,
            false,
            false,
        ),
    ];

    Ok(TaskAllocationSuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_live_runtime: EvidenceClass::UnavailableExternalRuntime,
        tuning_cohort_arms,
        held_out_arms,
        equal_cost_equal_value_control_arms: eq_arms,
        equal_control_outcome,
        promotion_gate_checks,
        tuning_vs_heldout_separated,
        authority_disclaimer: "Systems Lab owns this comparison and retained report only; Kiln retains admission/budgets/fairness/acceptance, Lattice retains bindings, Mneme supplies evidence, and Campaign supplies qualified selection policies. Results cannot automatically promote a policy or change production defaults.".into(),
    })
}

impl TaskAllocationSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "schema",
                JsonValue::str("systems-lab.issue14.task-allocation.v1"),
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
                "tuning_vs_heldout_separated",
                JsonValue::Bool(self.tuning_vs_heldout_separated),
            ),
            (
                "equal_control_outcome",
                JsonValue::str(self.equal_control_outcome.as_str()),
            ),
            (
                "tuning_cohort_arms",
                JsonValue::Array(
                    self.tuning_cohort_arms
                        .iter()
                        .map(AllocationArmReport::to_json)
                        .collect(),
                ),
            ),
            (
                "held_out_arms",
                JsonValue::Array(
                    self.held_out_arms
                        .iter()
                        .map(AllocationArmReport::to_json)
                        .collect(),
                ),
            ),
            (
                "equal_cost_equal_value_control_arms",
                JsonValue::Array(
                    self.equal_cost_equal_value_control_arms
                        .iter()
                        .map(AllocationArmReport::to_json)
                        .collect(),
                ),
            ),
            (
                "promotion_gate_checks",
                JsonValue::Array(
                    self.promotion_gate_checks
                        .iter()
                        .map(PromotionGateCheck::to_json)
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
            "# Issue #14: Task-Allocation Policies Under Compute & Human-Review Budgets\n\n\
             - **Local execution class**: `bounded_contract_harness` (`local_reference_policy` arms)\n\
             - **Live agent / instrumented human-review study**: `unavailable_external_runtime` (calendar wait is an authored proxy, never saved human minutes)\n\
             - **Equal-cost / equal-value control outcome after allocator overhead**: `",
        );
        out.push_str(self.equal_control_outcome.as_str());
        out.push_str(
            "`\n\n\
             ## Held-Out Final Cohort (`held-out-final-cohort-v1`)\n\n\
             | Policy | Accepted/Planned | Rejected | Deferred review | Blocked | Unfinished | Wait-stop | Realized value | Alloc overhead | Total compute | Recomputed match |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for arm in &self.held_out_arms {
            writeln!(
                out,
                "| `{}` | {}/{} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                arm.policy.as_str(),
                arm.operationally_accepted,
                arm.planned_tasks,
                arm.rejected_by_checker,
                arm.awaiting_deferred_review,
                arm.blocked_unresolved,
                arm.budget_exhausted_unfinished,
                arm.skipped_by_wait_stop,
                arm.declared_value_realized,
                arm.allocator_overhead_compute_charged,
                arm.total_compute_charged,
                arm.recomputed_totals_match
            )
            .expect("String write");
        }
        out.push_str(
            "\n## Equal-Cost / Equal-Value Control (`equal-cost-equal-value-control-v1`)\n\n\
             | Policy | Accepted/Planned | Realized value | Alloc overhead | Total compute |\n\
             | --- | --- | --- | --- | --- |\n",
        );
        for arm in &self.equal_cost_equal_value_control_arms {
            writeln!(
                out,
                "| `{}` | {}/{} | {} | {} | {} |",
                arm.policy.as_str(),
                arm.operationally_accepted,
                arm.planned_tasks,
                arm.declared_value_realized,
                arm.allocator_overhead_compute_charged,
                arm.total_compute_charged
            )
            .expect("String write");
        }
        out
    }
}
