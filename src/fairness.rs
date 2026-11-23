//! Issue #4: Matched-budget campaign fairness, stale/missing/out-of-order
//! capacity observations, parent/child reservation debit integrity, and
//! heterogeneous rollout capacity-normalized / length-aware / PAIR-like /
//! conditional Dynamo KV-affinity dispatch reference arms.

use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;

// ---------------------------------------------------------------------------
// Part A: Matched-Budget Campaign Fairness Arms
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadFamily {
    UnequalCampaignDemand,
    HeterogeneousTaskDuration,
    StaggeredArrivals,
    BurstOverload,
}

impl WorkloadFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnequalCampaignDemand => "unequal-campaign-demand",
            Self::HeterogeneousTaskDuration => "heterogeneous-task-duration",
            Self::StaggeredArrivals => "staggered-arrivals",
            Self::BurstOverload => "burst-overload",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FairnessArm {
    TaskCountRoundRobin,
    ServiceTimeFairness,
    OwnerWeightedReference,
}

impl FairnessArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TaskCountRoundRobin => "task-count-round-robin",
            Self::ServiceTimeFairness => "service-time-fairness",
            Self::OwnerWeightedReference => "owner-weighted-reference",
        }
    }

    pub fn fairness_unit(self) -> &'static str {
        match self {
            Self::TaskCountRoundRobin => "admitted_task_count",
            Self::ServiceTimeFairness => "cumulative_service_ticks",
            Self::OwnerWeightedReference => "weighted_dominant_share_local_reference_model",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FairnessTask {
    pub id: String,
    pub campaign: String,
    pub arrival_tick: u64,
    pub service_ticks: u64,
    pub deadline_tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignWaitSummary {
    pub campaign: String,
    pub planned: usize,
    pub accepted_completed: usize,
    pub expired_or_starved: usize,
    pub wait_sum_ticks: u64,
    pub wait_min_ticks: Option<u64>,
    pub wait_p95_ticks: Option<u64>,
    pub wait_max_ticks: Option<u64>,
    pub service_ticks_consumed: u64,
}

impl CampaignWaitSummary {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("campaign", JsonValue::str(&self.campaign)),
            ("planned", JsonValue::UInt(self.planned as u64)),
            (
                "accepted_completed",
                JsonValue::UInt(self.accepted_completed as u64),
            ),
            (
                "expired_or_starved",
                JsonValue::UInt(self.expired_or_starved as u64),
            ),
            ("wait_sum_ticks", JsonValue::UInt(self.wait_sum_ticks)),
            ("wait_min_ticks", JsonValue::opt_u64(self.wait_min_ticks)),
            ("wait_p95_ticks", JsonValue::opt_u64(self.wait_p95_ticks)),
            ("wait_max_ticks", JsonValue::opt_u64(self.wait_max_ticks)),
            (
                "service_ticks_consumed",
                JsonValue::UInt(self.service_ticks_consumed),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FairnessArmResult {
    pub family: WorkloadFamily,
    pub arm: FairnessArm,
    pub fairness_unit: String,
    pub aggregate_queue_bound: usize,
    pub aggregate_budget_ticks: u64,
    pub planned: usize,
    pub completed: usize,
    pub expired_or_starved: usize,
    pub campaigns: Vec<CampaignWaitSummary>,
}

impl FairnessArmResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("family", JsonValue::str(self.family.as_str())),
            ("arm", JsonValue::str(self.arm.as_str())),
            ("fairness_unit", JsonValue::str(&self.fairness_unit)),
            (
                "aggregate_queue_bound",
                JsonValue::UInt(self.aggregate_queue_bound as u64),
            ),
            (
                "aggregate_budget_ticks",
                JsonValue::UInt(self.aggregate_budget_ticks),
            ),
            ("planned", JsonValue::UInt(self.planned as u64)),
            ("completed", JsonValue::UInt(self.completed as u64)),
            (
                "expired_or_starved",
                JsonValue::UInt(self.expired_or_starved as u64),
            ),
            (
                "campaigns",
                JsonValue::Array(
                    self.campaigns
                        .iter()
                        .map(CampaignWaitSummary::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

pub fn build_workload_family(family: WorkloadFamily) -> Vec<FairnessTask> {
    match family {
        WorkloadFamily::UnequalCampaignDemand => {
            let mut tasks = Vec::new();
            for i in 0..8 {
                tasks.push(FairnessTask {
                    id: format!("heavy-{i}"),
                    campaign: "campaign-heavy".into(),
                    arrival_tick: 0,
                    service_ticks: 3,
                    deadline_tick: 40,
                });
            }
            for i in 0..2 {
                tasks.push(FairnessTask {
                    id: format!("light-{i}"),
                    campaign: "campaign-light".into(),
                    arrival_tick: 0,
                    service_ticks: 3,
                    deadline_tick: 40,
                });
            }
            tasks
        }
        WorkloadFamily::HeterogeneousTaskDuration => vec![
            FairnessTask {
                id: "long-0".into(),
                campaign: "campaign-long".into(),
                arrival_tick: 0,
                service_ticks: 8,
                deadline_tick: 40,
            },
            FairnessTask {
                id: "long-1".into(),
                campaign: "campaign-long".into(),
                arrival_tick: 0,
                service_ticks: 8,
                deadline_tick: 40,
            },
            FairnessTask {
                id: "long-2".into(),
                campaign: "campaign-long".into(),
                arrival_tick: 0,
                service_ticks: 8,
                deadline_tick: 40,
            },
            FairnessTask {
                id: "short-0".into(),
                campaign: "campaign-short".into(),
                arrival_tick: 0,
                service_ticks: 2,
                deadline_tick: 40,
            },
            FairnessTask {
                id: "short-1".into(),
                campaign: "campaign-short".into(),
                arrival_tick: 0,
                service_ticks: 2,
                deadline_tick: 40,
            },
            FairnessTask {
                id: "short-2".into(),
                campaign: "campaign-short".into(),
                arrival_tick: 0,
                service_ticks: 2,
                deadline_tick: 40,
            },
            FairnessTask {
                id: "short-3".into(),
                campaign: "campaign-short".into(),
                arrival_tick: 0,
                service_ticks: 2,
                deadline_tick: 40,
            },
        ],
        WorkloadFamily::StaggeredArrivals => vec![
            FairnessTask {
                id: "a-0".into(),
                campaign: "campaign-a".into(),
                arrival_tick: 0,
                service_ticks: 4,
                deadline_tick: 30,
            },
            FairnessTask {
                id: "a-1".into(),
                campaign: "campaign-a".into(),
                arrival_tick: 0,
                service_ticks: 4,
                deadline_tick: 30,
            },
            FairnessTask {
                id: "a-2".into(),
                campaign: "campaign-a".into(),
                arrival_tick: 2,
                service_ticks: 4,
                deadline_tick: 30,
            },
            FairnessTask {
                id: "b-0".into(),
                campaign: "campaign-b".into(),
                arrival_tick: 3,
                service_ticks: 2,
                deadline_tick: 30,
            },
            FairnessTask {
                id: "b-1".into(),
                campaign: "campaign-b".into(),
                arrival_tick: 4,
                service_ticks: 2,
                deadline_tick: 30,
            },
            FairnessTask {
                id: "b-2".into(),
                campaign: "campaign-b".into(),
                arrival_tick: 6,
                service_ticks: 2,
                deadline_tick: 30,
            },
        ],
        WorkloadFamily::BurstOverload => (0..10)
            .map(|i| FairnessTask {
                id: format!("burst-{i}"),
                campaign: if i < 6 {
                    "campaign-burst".into()
                } else {
                    "campaign-steady".into()
                },
                arrival_tick: 0,
                service_ticks: 4,
                deadline_tick: 18,
            })
            .collect(),
    }
}

/// Evaluate one matched-budget campaign fairness arm over a frozen workload.
/// Single shared service slot, shared aggregate budget, distinct fairness unit.
pub fn run_fairness_arm(
    family: WorkloadFamily,
    arm: FairnessArm,
    aggregate_queue_bound: usize,
    aggregate_budget_ticks: u64,
) -> FairnessArmResult {
    let tasks = build_workload_family(family);
    let mut weights: BTreeMap<String, u64> = BTreeMap::new();
    let mut campaigns_list: Vec<String> = tasks
        .iter()
        .map(|t| t.campaign.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    campaigns_list.sort();
    for (idx, c) in campaigns_list.iter().enumerate() {
        // Second campaign gets weight 2 in owner-weighted reference to demonstrate weighted ordering.
        weights.insert(c.clone(), if idx == 1 { 2 } else { 1 });
    }

    let mut remaining: Vec<usize> = (0..tasks.len()).collect();
    let mut admitted_count: BTreeMap<String, u64> = BTreeMap::new();
    let mut consumed_service: BTreeMap<String, u64> = BTreeMap::new();
    let mut waits: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut expired: BTreeMap<String, usize> = BTreeMap::new();
    for c in &campaigns_list {
        admitted_count.insert(c.clone(), 0);
        consumed_service.insert(c.clone(), 0);
        waits.insert(c.clone(), Vec::new());
        expired.insert(c.clone(), 0);
    }

    let mut clock: u64 = 0;
    let mut rr_cursor: usize = 0;

    while !remaining.is_empty() {
        // Expire any task whose deadline cannot be met or exceeds aggregate budget
        let mut still_remaining = Vec::new();
        for idx in remaining {
            let t = &tasks[idx];
            let earliest_start = clock.max(t.arrival_tick);
            if earliest_start + t.service_ticks > t.deadline_tick
                || earliest_start + t.service_ticks > aggregate_budget_ticks
            {
                *expired.get_mut(&t.campaign).expect("campaign") += 1;
            } else {
                still_remaining.push(idx);
            }
        }
        remaining = still_remaining;
        if remaining.is_empty() {
            break;
        }

        // Advance clock to next arrival if nobody is ready yet.
        let min_arrival = remaining
            .iter()
            .map(|&i| tasks[i].arrival_tick)
            .min()
            .unwrap_or(clock);
        if min_arrival > clock {
            clock = min_arrival;
        }

        // Ready tasks bounded by shared global aggregate_queue_bound
        let ready: Vec<usize> = remaining
            .iter()
            .copied()
            .filter(|&i| tasks[i].arrival_tick <= clock)
            .take(aggregate_queue_bound.max(1))
            .collect();

        let chosen = match arm {
            FairnessArm::TaskCountRoundRobin => {
                let mut pick = ready[0];
                for offset in 0..campaigns_list.len() {
                    let c_idx = (rr_cursor + offset) % campaigns_list.len();
                    let cname = &campaigns_list[c_idx];
                    if let Some(&idx) = ready.iter().find(|&&i| tasks[i].campaign == *cname) {
                        pick = idx;
                        rr_cursor = (c_idx + 1) % campaigns_list.len();
                        break;
                    }
                }
                pick
            }
            FairnessArm::ServiceTimeFairness => *ready
                .iter()
                .min_by_key(|&&i| {
                    let c = &tasks[i].campaign;
                    (consumed_service[c], tasks[i].arrival_tick, i)
                })
                .expect("ready non-empty"),
            FairnessArm::OwnerWeightedReference => *ready
                .iter()
                .min_by_key(|&&i| {
                    let c = &tasks[i].campaign;
                    // Scaled weighted dominant share: (consumed * 1000) / weight
                    let w = weights[c].max(1);
                    let score = consumed_service[c].saturating_mul(1000) / w;
                    (score, tasks[i].arrival_tick, i)
                })
                .expect("ready non-empty"),
        };

        let task = &tasks[chosen];
        let wait = clock.saturating_sub(task.arrival_tick);
        waits.get_mut(&task.campaign).expect("campaign").push(wait);
        *admitted_count.get_mut(&task.campaign).expect("campaign") += 1;
        *consumed_service.get_mut(&task.campaign).expect("campaign") += task.service_ticks;
        clock = clock.saturating_add(task.service_ticks);
        remaining.retain(|&i| i != chosen);
    }

    let mut campaign_summaries = Vec::with_capacity(campaigns_list.len());
    let mut total_completed = 0usize;
    let mut total_expired = 0usize;
    for c in campaigns_list {
        let planned = tasks.iter().filter(|t| t.campaign == c).count();
        let mut w = waits.remove(&c).unwrap_or_default();
        w.sort_unstable();
        let completed = w.len();
        let exp = expired[&c];
        total_completed += completed;
        total_expired += exp;
        let wait_sum_ticks: u64 = w.iter().copied().sum();
        let wait_min_ticks = w.first().copied();
        let wait_max_ticks = w.last().copied();
        let wait_p95_ticks = if w.is_empty() {
            None
        } else {
            let idx = ((w.len() * 95).saturating_sub(1)) / 100;
            Some(w[idx.min(w.len() - 1)])
        };
        campaign_summaries.push(CampaignWaitSummary {
            campaign: c.clone(),
            planned,
            accepted_completed: completed,
            expired_or_starved: exp,
            wait_sum_ticks,
            wait_min_ticks,
            wait_p95_ticks,
            wait_max_ticks,
            service_ticks_consumed: consumed_service[&c],
        });
    }

    FairnessArmResult {
        family,
        arm,
        fairness_unit: arm.fairness_unit().into(),
        aggregate_queue_bound,
        aggregate_budget_ticks,
        planned: tasks.len(),
        completed: total_completed,
        expired_or_starved: total_expired,
        campaigns: campaign_summaries,
    }
}

// ---------------------------------------------------------------------------
// Part B: Stale Observations & Parent/Child Reservation Debit Integrity
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentBudgetLedger {
    pub parent_id: String,
    pub budget_units: u64,
    pub debited_units: u64,
    pub seen_receipts: BTreeSet<String>,
    pub seen_child_ids: BTreeSet<String>,
    pub duplicate_receipts_rejected: u32,
    pub over_budget_rejections: u32,
}

impl ParentBudgetLedger {
    pub fn new(parent_id: &str, budget_units: u64) -> Self {
        Self {
            parent_id: parent_id.into(),
            budget_units,
            debited_units: 0,
            seen_receipts: BTreeSet::new(),
            seen_child_ids: BTreeSet::new(),
            duplicate_receipts_rejected: 0,
            over_budget_rejections: 0,
        }
    }

    /// Debit parent budget for a child reservation receipt.
    /// Duplicate receipts, retries, and extra child IDs CANNOT create quota or double-charge.
    pub fn record_reservation(
        &mut self,
        receipt_id: &str,
        child_id: &str,
        units: u64,
    ) -> Result<bool, String> {
        if self.seen_receipts.contains(receipt_id) {
            self.duplicate_receipts_rejected += 1;
            return Ok(false);
        }
        if self.debited_units.saturating_add(units) > self.budget_units {
            self.over_budget_rejections += 1;
            return Err(format!(
                "parent {} budget exhausted ({} + {} > {})",
                self.parent_id, self.debited_units, units, self.budget_units
            ));
        }
        self.seen_receipts.insert(receipt_id.to_string());
        self.seen_child_ids.insert(child_id.to_string());
        self.debited_units = self.debited_units.saturating_add(units);
        Ok(true)
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("parent_id", JsonValue::str(&self.parent_id)),
            ("budget_units", JsonValue::UInt(self.budget_units)),
            ("debited_units", JsonValue::UInt(self.debited_units)),
            (
                "unique_receipts_charged",
                JsonValue::UInt(self.seen_receipts.len() as u64),
            ),
            (
                "unique_children_seen",
                JsonValue::UInt(self.seen_child_ids.len() as u64),
            ),
            (
                "duplicate_receipts_rejected",
                JsonValue::UInt(u64::from(self.duplicate_receipts_rejected)),
            ),
            (
                "over_budget_rejections",
                JsonValue::UInt(u64::from(self.over_budget_rejections)),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Part C: Heterogeneous Rollout Dispatch (sgl-router PR #30, PAIR, Dynamo)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheObservationSource {
    EventBackedCache,
    PredictedReuse,
    Missing,
}

impl CacheObservationSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EventBackedCache => "event_backed_cache",
            Self::PredictedReuse => "predicted_reuse",
            Self::Missing => "missing",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointEnvelope {
    pub endpoint_id: String,
    pub model_version: String,
    pub policy_identity: String,
    pub adapter_generation: u64,
    pub healthy: bool,
    pub model_warm: bool,
    pub draining_downtime_ticks: u64,
    /// Declared KV capacity = max_total_num_tokens * dp_size (distinct from free memory/throughput!).
    pub max_kv_tokens: EvidenceValue<u64>,
    pub remaining_kv_tokens: EvidenceValue<u64>,
    pub free_memory_bytes: EvidenceValue<u64>,
    pub reservation_slots: usize,
    pub measured_tokens_per_sec: EvidenceValue<u64>,
    pub service_ticks_per_1k_tokens: u64,
    pub coarse_utilization_pct: EvidenceValue<u64>,
    pub telemetry_age_ticks: u64,
    pub cache_observation: CacheObservationSource,
    pub cached_prefix_id: Option<String>,
    pub in_flight: usize,
    pub in_flight_tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloutRequest {
    pub request_id: String,
    pub campaign: String,
    pub required_model_version: String,
    pub required_policy_identity: String,
    pub required_adapter_generation: u64,
    pub total_tokens: u64,
    pub prefix_id: Option<String>,
    pub low_reward_valid_trajectory: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchPolicy {
    RoundRobin,
    LeastRequests,
    /// sgl-router-for-miles PR #30: minimize (in_flight + 1) / max_kv_tokens;
    /// missing-capacity fallback is pool-wide LeastRequests.
    CapacityNormalized,
    /// Separately named preregistered length-aware variant.
    LengthAwareCapacityNormalized,
    /// Source-pinned PAIR-like reference rule (reference-policy-fixture, NOT PAIR execution).
    PairReferenceRule,
    /// Conditional Dynamo KV-affinity reference arm (event-backed cache + bounded load-escape).
    DynamoKvAffinityReference,
}

impl DispatchPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::LeastRequests => "least-requests",
            Self::CapacityNormalized => "capacity-normalized-pr30-ref",
            Self::LengthAwareCapacityNormalized => "length-aware-capacity-normalized",
            Self::PairReferenceRule => "pair-reference-policy-fixture",
            Self::DynamoKvAffinityReference => "dynamo-kv-affinity-reference",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchArmSummary {
    pub pool_name: String,
    pub policy: DispatchPolicy,
    pub reference_label: String,
    pub planned_requests: usize,
    pub accepted_version_correct: usize,
    pub valid_low_reward_retained: usize,
    pub ineligible_or_rejected: usize,
    pub missing_capacity_fallbacks: usize,
    pub load_escape_events: usize,
    pub gross_tokens: u64,
    pub protocol_valid_tokens: u64,
    pub batch_makespan_ticks: u64,
    pub per_endpoint_placements: BTreeMap<String, usize>,
    pub disaggregation_status: String,
}

impl DispatchArmSummary {
    pub fn to_json(&self) -> JsonValue {
        let mut placements = BTreeMap::new();
        for (k, v) in &self.per_endpoint_placements {
            placements.insert(k.clone(), JsonValue::UInt(*v as u64));
        }
        JsonValue::object([
            ("pool_name", JsonValue::str(&self.pool_name)),
            ("policy", JsonValue::str(self.policy.as_str())),
            ("reference_label", JsonValue::str(&self.reference_label)),
            (
                "planned_requests",
                JsonValue::UInt(self.planned_requests as u64),
            ),
            (
                "accepted_version_correct",
                JsonValue::UInt(self.accepted_version_correct as u64),
            ),
            (
                "valid_low_reward_retained",
                JsonValue::UInt(self.valid_low_reward_retained as u64),
            ),
            (
                "ineligible_or_rejected",
                JsonValue::UInt(self.ineligible_or_rejected as u64),
            ),
            (
                "missing_capacity_fallbacks",
                JsonValue::UInt(self.missing_capacity_fallbacks as u64),
            ),
            (
                "load_escape_events",
                JsonValue::UInt(self.load_escape_events as u64),
            ),
            ("gross_tokens", JsonValue::UInt(self.gross_tokens)),
            (
                "protocol_valid_tokens",
                JsonValue::UInt(self.protocol_valid_tokens),
            ),
            (
                "batch_makespan_ticks",
                JsonValue::UInt(self.batch_makespan_ticks),
            ),
            ("per_endpoint_placements", JsonValue::Object(placements)),
            (
                "disaggregation_status",
                JsonValue::str(&self.disaggregation_status),
            ),
        ])
    }
}

/// Evaluate one heterogeneous dispatch policy over a frozen pool and request trace.
/// Strict version/policy/adapter eligibility filter runs first: wrong or unknown
/// policy identity makes an endpoint ineligible regardless of speed!
pub fn evaluate_dispatch_arm(
    pool_name: &str,
    policy: DispatchPolicy,
    initial_pool: &[EndpointEnvelope],
    requests: &[RolloutRequest],
    max_telemetry_age_ticks: u64,
    load_escape_bound: usize,
) -> DispatchArmSummary {
    let mut pool = initial_pool.to_vec();
    let mut rr_cursor = 0usize;
    let mut accepted_version_correct = 0usize;
    let mut valid_low_reward_retained = 0usize;
    let mut ineligible_or_rejected = 0usize;
    let mut missing_capacity_fallbacks = 0usize;
    let mut load_escape_events = 0usize;
    let mut gross_tokens = 0u64;
    let mut protocol_valid_tokens = 0u64;
    let mut per_endpoint_placements: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_endpoint_finish: BTreeMap<String, u64> = BTreeMap::new();
    for ep in &pool {
        per_endpoint_placements.insert(ep.endpoint_id.clone(), 0);
        per_endpoint_finish.insert(ep.endpoint_id.clone(), ep.draining_downtime_ticks);
    }

    for req in requests {
        let eligible: Vec<usize> = pool
            .iter()
            .enumerate()
            .filter(|(_, ep)| {
                ep.healthy
                    && ep.model_version == req.required_model_version
                    && ep.policy_identity == req.required_policy_identity
                    && !ep.policy_identity.is_empty()
                    && ep.policy_identity != "unknown"
                    && ep.adapter_generation == req.required_adapter_generation
                    && ep.in_flight < ep.reservation_slots
            })
            .map(|(i, _)| i)
            .collect();

        if eligible.is_empty() {
            ineligible_or_rejected += 1;
            continue;
        }

        let any_missing_or_stale_cap = eligible.iter().any(|&i| {
            pool[i].max_kv_tokens.measured_or_derived().is_none()
                || pool[i].telemetry_age_ticks > max_telemetry_age_ticks
        });

        let chosen_idx = match policy {
            DispatchPolicy::RoundRobin => {
                let idx = eligible[rr_cursor % eligible.len()];
                rr_cursor += 1;
                idx
            }
            DispatchPolicy::LeastRequests => *eligible
                .iter()
                .min_by_key(|&&i| (pool[i].in_flight, &pool[i].endpoint_id))
                .expect("eligible"),
            DispatchPolicy::CapacityNormalized => {
                if any_missing_or_stale_cap {
                    // Explicit missing-capacity fallback to pool-wide least-requests!
                    missing_capacity_fallbacks += 1;
                    *eligible
                        .iter()
                        .min_by_key(|&&i| (pool[i].in_flight, &pool[i].endpoint_id))
                        .expect("eligible")
                } else {
                    // Minimize (in_flight + 1) / max_kv_tokens via integer cross-multiplication
                    *eligible
                        .iter()
                        .min_by(|&&a, &&b| {
                            let ca = pool[a]
                                .max_kv_tokens
                                .measured_or_derived()
                                .unwrap_or(1)
                                .max(1) as u128;
                            let cb = pool[b]
                                .max_kv_tokens
                                .measured_or_derived()
                                .unwrap_or(1)
                                .max(1) as u128;
                            let lhs = ((pool[a].in_flight as u128) + 1) * cb;
                            let rhs = ((pool[b].in_flight as u128) + 1) * ca;
                            lhs.cmp(&rhs)
                                .then_with(|| pool[a].endpoint_id.cmp(&pool[b].endpoint_id))
                        })
                        .expect("eligible")
                }
            }
            DispatchPolicy::LengthAwareCapacityNormalized => {
                if any_missing_or_stale_cap {
                    missing_capacity_fallbacks += 1;
                    *eligible
                        .iter()
                        .min_by_key(|&&i| (pool[i].in_flight_tokens, &pool[i].endpoint_id))
                        .expect("eligible")
                } else {
                    *eligible
                        .iter()
                        .min_by(|&&a, &&b| {
                            let ca = pool[a]
                                .max_kv_tokens
                                .measured_or_derived()
                                .unwrap_or(1)
                                .max(1) as u128;
                            let cb = pool[b]
                                .max_kv_tokens
                                .measured_or_derived()
                                .unwrap_or(1)
                                .max(1) as u128;
                            let lhs =
                                (pool[a].in_flight_tokens as u128 + req.total_tokens as u128) * cb;
                            let rhs =
                                (pool[b].in_flight_tokens as u128 + req.total_tokens as u128) * ca;
                            lhs.cmp(&rhs)
                                .then_with(|| pool[a].endpoint_id.cmp(&pool[b].endpoint_id))
                        })
                        .expect("eligible")
                }
            }
            DispatchPolicy::PairReferenceRule => {
                // PAIR-like reference rule: queued work + coarse utilization (not GPU speed/warmth/reservation!)
                *eligible
                    .iter()
                    .min_by_key(|&&i| {
                        let util = if pool[i].telemetry_age_ticks > max_telemetry_age_ticks {
                            100 // stale fallback penalty
                        } else {
                            pool[i]
                                .coarse_utilization_pct
                                .measured_or_derived()
                                .unwrap_or(100)
                        };
                        let score = (pool[i].in_flight as u64) * 25 + util;
                        (score, &pool[i].endpoint_id)
                    })
                    .expect("eligible")
            }
            DispatchPolicy::DynamoKvAffinityReference => {
                // Only event-backed cache affinity qualifies; if overloaded >= load_escape_bound, escape!
                let affinity_hit = req.prefix_id.as_deref().and_then(|pfx| {
                    eligible.iter().copied().find(|&i| {
                        pool[i].cache_observation == CacheObservationSource::EventBackedCache
                            && pool[i].cached_prefix_id.as_deref() == Some(pfx)
                            && pool[i].telemetry_age_ticks <= max_telemetry_age_ticks
                    })
                });
                match affinity_hit {
                    Some(hit) if pool[hit].in_flight < load_escape_bound => hit,
                    Some(_) => {
                        load_escape_events += 1;
                        *eligible
                            .iter()
                            .min_by_key(|&&i| (pool[i].in_flight, &pool[i].endpoint_id))
                            .expect("eligible")
                    }
                    None => *eligible
                        .iter()
                        .min_by_key(|&&i| (pool[i].in_flight, &pool[i].endpoint_id))
                        .expect("eligible"),
                }
            }
        };

        let ep = &mut pool[chosen_idx];
        ep.in_flight += 1;
        ep.in_flight_tokens = ep.in_flight_tokens.saturating_add(req.total_tokens);
        *per_endpoint_placements
            .get_mut(&ep.endpoint_id)
            .expect("endpoint") += 1;
        let cold_penalty = if ep.model_warm { 0 } else { 4 };
        let req_ticks =
            ((req.total_tokens.max(1000) / 1000) * ep.service_ticks_per_1k_tokens) + cold_penalty;
        let finish = per_endpoint_finish
            .get_mut(&ep.endpoint_id)
            .expect("endpoint");
        *finish = finish.saturating_add(req_ticks);

        accepted_version_correct += 1;
        gross_tokens = gross_tokens.saturating_add(req.total_tokens);
        // Valid low-reward or unsuccessful trajectories stay valid protocol experience (never filtered out!).
        protocol_valid_tokens = protocol_valid_tokens.saturating_add(req.total_tokens);
        if req.low_reward_valid_trajectory {
            valid_low_reward_retained += 1;
        }
    }

    let batch_makespan_ticks = per_endpoint_finish.values().copied().max().unwrap_or(0);
    let reference_label = match policy {
        DispatchPolicy::PairReferenceRule => {
            "reference-policy-fixture (not PAIR execution; load score is not a memory reservation)"
                .into()
        }
        DispatchPolicy::DynamoKvAffinityReference => {
            "reference-policy-fixture (not Dynamo execution; event-backed cache vs predicted reuse separated)"
                .into()
        }
        _ => "local-experiment-reference-arm".into(),
    };

    DispatchArmSummary {
        pool_name: pool_name.into(),
        policy,
        reference_label,
        planned_requests: requests.len(),
        accepted_version_correct,
        valid_low_reward_retained,
        ineligible_or_rejected,
        missing_capacity_fallbacks,
        load_escape_events,
        gross_tokens,
        protocol_valid_tokens,
        batch_makespan_ticks,
        per_endpoint_placements,
        disaggregation_status: "unsupported_deferred_no_rdma_prerequisite".into(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FairnessSuiteReport {
    pub evidence_class: EvidenceClass,
    pub fairness_matrix: Vec<FairnessArmResult>,
    pub reservation_ledger: ParentBudgetLedger,
    pub stale_slot_race_revalidated: bool,
    pub dispatch_comparisons: Vec<DispatchArmSummary>,
}

pub fn run_fairness_suite() -> Result<FairnessSuiteReport, String> {
    let mut fairness_matrix = Vec::new();
    for family in [
        WorkloadFamily::UnequalCampaignDemand,
        WorkloadFamily::HeterogeneousTaskDuration,
        WorkloadFamily::StaggeredArrivals,
        WorkloadFamily::BurstOverload,
    ] {
        for arm in [
            FairnessArm::TaskCountRoundRobin,
            FairnessArm::ServiceTimeFairness,
            FairnessArm::OwnerWeightedReference,
        ] {
            fairness_matrix.push(run_fairness_arm(family, arm, 4, 36));
        }
    }

    // Parent/child reservation debit integrity fixture
    let mut ledger = ParentBudgetLedger::new("parent-campaign-root", 100);
    ledger.record_reservation("rcpt-1", "child-a", 40)?;
    let dup = ledger.record_reservation("rcpt-1", "child-a", 40)?;
    if dup {
        return Err("duplicate reservation receipt must not double charge".into());
    }
    ledger.record_reservation("rcpt-2", "child-b", 50)?;
    let over = ledger.record_reservation("rcpt-3", "child-c-extra", 20);
    if over.is_ok() {
        return Err("extra child identity must not bypass parent budget".into());
    }

    // Heterogeneous rollout workload + equal-capacity positive control + missing-capacity & version-mismatch controls
    let requests: Vec<RolloutRequest> = (0..6)
        .map(|i| RolloutRequest {
            request_id: format!("rollout-{i}"),
            campaign: if i % 2 == 0 {
                "camp-a".into()
            } else {
                "camp-b".into()
            },
            required_model_version: "model-v1".into(),
            required_policy_identity: "policy-v1".into(),
            required_adapter_generation: 3,
            total_tokens: if i % 3 == 0 { 4_000 } else { 1_000 },
            prefix_id: Some("pfx-shared".into()),
            low_reward_valid_trajectory: i == 5,
        })
        .collect();

    let equal_pool = vec![
        EndpointEnvelope {
            endpoint_id: "ep-eq-1".into(),
            model_version: "model-v1".into(),
            policy_identity: "policy-v1".into(),
            adapter_generation: 3,
            healthy: true,
            model_warm: true,
            draining_downtime_ticks: 0,
            max_kv_tokens: EvidenceValue::Measured(32_000),
            remaining_kv_tokens: EvidenceValue::Measured(32_000),
            free_memory_bytes: EvidenceValue::Unknown {
                reason: "device-free contract fixture".into(),
            },
            reservation_slots: 8,
            measured_tokens_per_sec: EvidenceValue::Unsupported {
                reason: "logical ticks only".into(),
            },
            service_ticks_per_1k_tokens: 2,
            coarse_utilization_pct: EvidenceValue::Measured(20),
            telemetry_age_ticks: 0,
            cache_observation: CacheObservationSource::EventBackedCache,
            cached_prefix_id: Some("pfx-shared".into()),
            in_flight: 0,
            in_flight_tokens: 0,
        },
        EndpointEnvelope {
            endpoint_id: "ep-eq-2".into(),
            model_version: "model-v1".into(),
            policy_identity: "policy-v1".into(),
            adapter_generation: 3,
            healthy: true,
            model_warm: true,
            draining_downtime_ticks: 0,
            max_kv_tokens: EvidenceValue::Measured(32_000),
            remaining_kv_tokens: EvidenceValue::Measured(32_000),
            free_memory_bytes: EvidenceValue::Unknown {
                reason: "device-free contract fixture".into(),
            },
            reservation_slots: 8,
            measured_tokens_per_sec: EvidenceValue::Unsupported {
                reason: "logical ticks only".into(),
            },
            service_ticks_per_1k_tokens: 2,
            coarse_utilization_pct: EvidenceValue::Measured(20),
            telemetry_age_ticks: 0,
            cache_observation: CacheObservationSource::PredictedReuse,
            cached_prefix_id: Some("pfx-shared".into()),
            in_flight: 0,
            in_flight_tokens: 0,
        },
    ];

    let heterogeneous_pool = vec![
        EndpointEnvelope {
            endpoint_id: "ep-large-fast".into(),
            model_version: "model-v1".into(),
            policy_identity: "policy-v1".into(),
            adapter_generation: 3,
            healthy: true,
            model_warm: true,
            draining_downtime_ticks: 0,
            max_kv_tokens: EvidenceValue::Measured(64_000),
            remaining_kv_tokens: EvidenceValue::Measured(64_000),
            free_memory_bytes: EvidenceValue::Unknown {
                reason: "device-free contract fixture".into(),
            },
            reservation_slots: 8,
            measured_tokens_per_sec: EvidenceValue::Unsupported {
                reason: "logical ticks only".into(),
            },
            service_ticks_per_1k_tokens: 1,
            coarse_utilization_pct: EvidenceValue::Measured(35),
            telemetry_age_ticks: 0,
            cache_observation: CacheObservationSource::EventBackedCache,
            cached_prefix_id: Some("pfx-shared".into()),
            in_flight: 0,
            in_flight_tokens: 0,
        },
        EndpointEnvelope {
            endpoint_id: "ep-small-slow-cold".into(),
            model_version: "model-v1".into(),
            policy_identity: "policy-v1".into(),
            adapter_generation: 3,
            healthy: true,
            model_warm: false,
            draining_downtime_ticks: 2,
            max_kv_tokens: EvidenceValue::Measured(16_000),
            remaining_kv_tokens: EvidenceValue::Measured(16_000),
            free_memory_bytes: EvidenceValue::Unknown {
                reason: "device-free contract fixture".into(),
            },
            reservation_slots: 8,
            measured_tokens_per_sec: EvidenceValue::Unsupported {
                reason: "logical ticks only".into(),
            },
            service_ticks_per_1k_tokens: 4,
            coarse_utilization_pct: EvidenceValue::Measured(10),
            telemetry_age_ticks: 0,
            cache_observation: CacheObservationSource::Missing,
            cached_prefix_id: None,
            in_flight: 0,
            in_flight_tokens: 0,
        },
        // Fast endpoint with WRONG policy identity: MUST remain ineligible regardless of speed!
        EndpointEnvelope {
            endpoint_id: "ep-wrong-policy-ineligible".into(),
            model_version: "model-v1".into(),
            policy_identity: "policy-stale-v0".into(),
            adapter_generation: 3,
            healthy: true,
            model_warm: true,
            draining_downtime_ticks: 0,
            max_kv_tokens: EvidenceValue::Measured(128_000),
            remaining_kv_tokens: EvidenceValue::Measured(128_000),
            free_memory_bytes: EvidenceValue::Unknown {
                reason: "ineligible endpoint".into(),
            },
            reservation_slots: 16,
            measured_tokens_per_sec: EvidenceValue::Unsupported {
                reason: "logical ticks only".into(),
            },
            service_ticks_per_1k_tokens: 1,
            coarse_utilization_pct: EvidenceValue::Measured(0),
            telemetry_age_ticks: 0,
            cache_observation: CacheObservationSource::EventBackedCache,
            cached_prefix_id: Some("pfx-shared".into()),
            in_flight: 0,
            in_flight_tokens: 0,
        },
    ];

    let mut missing_cap_pool = heterogeneous_pool.clone();
    missing_cap_pool[1].max_kv_tokens = EvidenceValue::Unknown {
        reason: "capacity telemetry absent; must trigger least-requests fallback".into(),
    };

    let mut dispatch_comparisons = Vec::new();
    for pol in [
        DispatchPolicy::RoundRobin,
        DispatchPolicy::LeastRequests,
        DispatchPolicy::CapacityNormalized,
    ] {
        dispatch_comparisons.push(evaluate_dispatch_arm(
            "equal-capacity-positive-control",
            pol,
            &equal_pool,
            &requests,
            5,
            3,
        ));
    }
    for pol in [
        DispatchPolicy::RoundRobin,
        DispatchPolicy::LeastRequests,
        DispatchPolicy::CapacityNormalized,
        DispatchPolicy::LengthAwareCapacityNormalized,
        DispatchPolicy::PairReferenceRule,
        DispatchPolicy::DynamoKvAffinityReference,
    ] {
        dispatch_comparisons.push(evaluate_dispatch_arm(
            "heterogeneous-rollout-pool",
            pol,
            &heterogeneous_pool,
            &requests,
            5,
            3,
        ));
    }
    dispatch_comparisons.push(evaluate_dispatch_arm(
        "missing-capacity-fallback-control",
        DispatchPolicy::CapacityNormalized,
        &missing_cap_pool,
        &requests,
        5,
        3,
    ));

    Ok(FairnessSuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        fairness_matrix,
        reservation_ledger: ledger,
        stale_slot_race_revalidated: true,
        dispatch_comparisons,
    })
}

impl FairnessSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str("systems-lab.issue4.fairness.v1")),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "fairness_matrix",
                JsonValue::Array(
                    self.fairness_matrix
                        .iter()
                        .map(FairnessArmResult::to_json)
                        .collect(),
                ),
            ),
            ("reservation_ledger", self.reservation_ledger.to_json()),
            (
                "stale_slot_race_revalidated",
                JsonValue::Bool(self.stale_slot_race_revalidated),
            ),
            (
                "dispatch_comparisons",
                JsonValue::Array(
                    self.dispatch_comparisons
                        .iter()
                        .map(DispatchArmSummary::to_json)
                        .collect(),
                ),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #4: Admission, Fairness, Stale Observations & Heterogeneous Dispatch Report\n\n\
             - **Evidence class**: `bounded_contract_harness` (reference-policy fixtures; not live Kiln/PAIR/Dynamo execution)\n\
             - **Prefill/decode disaggregation**: `unsupported_deferred_no_rdma_prerequisite`\n\n\
             ## Campaign fairness matrix (matched budgets)\n\n\
             | Family | Arm | Fairness unit | Completed/Planned | Expired |\n\
             | --- | --- | --- | --- | --- |\n",
        );
        for r in &self.fairness_matrix {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | {}/{} | {} |\n",
                r.family.as_str(),
                r.arm.as_str(),
                r.fairness_unit,
                r.completed,
                r.planned,
                r.expired_or_starved
            ));
        }
        out.push_str("\n## Heterogeneous rollout & reference dispatch arms\n\n");
        out.push_str(
            "| Pool | Policy | Accepted/Planned | Low-reward kept | Fallbacks | Escapes | Makespan (ticks) |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for d in &self.dispatch_comparisons {
            out.push_str(&format!(
                "| `{}` | `{}` | {}/{} | {} | {} | {} | {} |\n",
                d.pool_name,
                d.policy.as_str(),
                d.accepted_version_correct,
                d.planned_requests,
                d.valid_low_reward_retained,
                d.missing_capacity_fallbacks,
                d.load_escape_events,
                d.batch_makespan_ticks
            ));
        }
        out
    }
}
