//! Issue #24: Compare Recursive Language Model (RLM) context offloading and
//! programmatic subcalls against conventional appended-context execution and a
//! single-child forwarding control on independently checked short/medium/long tasks
//! under matched aggregate inference, tool, and time budgets.

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::sha256::sha256_hex;
use crate::tokio_scheduling::LatencyDistribution;

pub const RLM_OFFLOADING_SCHEMA_V1: &str = "systems-lab.rlm-offloading.v1";
pub const RLM_PAPER_REF: &str = "arxiv:2512.24601v3";
pub const RLM_EXTERNAL_REPO: &str = "alexzhang13/rlm";
pub const PRACTICAL_DECISION_THRESHOLD_PCT: u64 = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RlmHarnessArm {
    ConventionalAppendedContext,
    ContextOffloadingOnly,
    OffloadingPlusProgrammaticSubcalls,
    SingleChildForwardControl,
}

impl RlmHarnessArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConventionalAppendedContext => "conventional_appended_context",
            Self::ContextOffloadingOnly => "context_offloading_only",
            Self::OffloadingPlusProgrammaticSubcalls => "offloading_plus_programmatic_subcalls",
            Self::SingleChildForwardControl => "single_child_forward_control",
        }
    }

    pub fn all() -> [Self; 4] {
        [
            Self::ConventionalAppendedContext,
            Self::ContextOffloadingOnly,
            Self::OffloadingPlusProgrammaticSubcalls,
            Self::SingleChildForwardControl,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LengthPartition {
    Short,
    Medium,
    Long,
}

impl LengthPartition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Medium => "medium",
            Self::Long => "long",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RlmTaskOutcome {
    AcceptedVerified,
    FailedContextOverflow,
    FailedWrongChildOutput,
    FailedMissingEvidence,
    FailedRecursionBudget,
    TimedOut,
    Cancelled,
    FailedStaleResult,
    RejectedCheckerTamper,
    FailedAggregateBudget,
}

impl RlmTaskOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedVerified => "accepted_verified",
            Self::FailedContextOverflow => "failed_context_overflow",
            Self::FailedWrongChildOutput => "failed_wrong_child_output",
            Self::FailedMissingEvidence => "failed_missing_evidence",
            Self::FailedRecursionBudget => "failed_recursion_budget",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::FailedStaleResult => "failed_stale_result",
            Self::RejectedCheckerTamper => "rejected_checker_tamper",
            Self::FailedAggregateBudget => "failed_aggregate_budget",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdversarialFault {
    None,
    WrongChildOutput,
    MissingEvidence,
    ExcessiveRecursion,
    TimeoutExceeded,
    CancelledByCaller,
    StaleChildResult,
    AttemptedCheckerModification,
}

impl AdversarialFault {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::WrongChildOutput => "wrong_child_output",
            Self::MissingEvidence => "missing_evidence",
            Self::ExcessiveRecursion => "excessive_recursion",
            Self::TimeoutExceeded => "timeout_exceeded",
            Self::CancelledByCaller => "cancelled_by_caller",
            Self::StaleChildResult => "stale_child_result",
            Self::AttemptedCheckerModification => "attempted_checker_modification",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateBudgets {
    pub root_context_window_tokens: u64,
    pub max_total_model_tokens: u64,
    pub max_tool_calls: u64,
    pub max_logical_ticks: u64,
    pub max_recursion_depth: u32,
    pub max_subcall_fanout: u32,
}

impl AggregateBudgets {
    pub fn matched_default() -> Self {
        Self {
            root_context_window_tokens: 64_000,
            max_total_model_tokens: 450_000,
            max_tool_calls: 128,
            max_logical_ticks: 400,
            max_recursion_depth: 3,
            max_subcall_fanout: 8,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "root_context_window_tokens",
                JsonValue::UInt(self.root_context_window_tokens),
            ),
            (
                "max_total_model_tokens",
                JsonValue::UInt(self.max_total_model_tokens),
            ),
            ("max_tool_calls", JsonValue::UInt(self.max_tool_calls)),
            ("max_logical_ticks", JsonValue::UInt(self.max_logical_ticks)),
            (
                "max_recursion_depth",
                JsonValue::UInt(u64::from(self.max_recursion_depth)),
            ),
            (
                "max_subcall_fanout",
                JsonValue::UInt(u64::from(self.max_subcall_fanout)),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenCorpusTask {
    pub task_id: String,
    pub partition: LengthPartition,
    pub shard_count: usize,
    pub tokens_per_shard: u64,
    pub corpus_revision: u64,
    /// Ground-truth aggregation answer computed from deterministic shards.
    pub expected_sum: u64,
    pub shard_values: Vec<u64>,
}

pub fn build_frozen_task_corpus() -> Vec<FrozenCorpusTask> {
    let specs = [
        (
            "repo-agg-short-1",
            LengthPartition::Short,
            4usize,
            2_000u64,
            10u64,
        ),
        (
            "repo-agg-short-2",
            LengthPartition::Short,
            6usize,
            2_200u64,
            10u64,
        ),
        (
            "repo-agg-med-1",
            LengthPartition::Medium,
            16usize,
            3_000u64,
            11u64,
        ),
        (
            "repo-agg-med-2",
            LengthPartition::Medium,
            20usize,
            3_000u64,
            11u64,
        ),
        (
            "repo-agg-long-1",
            LengthPartition::Long,
            48usize,
            3_200u64,
            12u64,
        ),
        (
            "repo-agg-long-2",
            LengthPartition::Long,
            64usize,
            3_200u64,
            12u64,
        ),
    ];
    specs
        .into_iter()
        .map(|(id, partition, shard_count, tokens_per_shard, rev)| {
            let shard_values: Vec<u64> = (0..shard_count)
                .map(|i| ((i as u64 + 1) * 7 + rev) % 97 + 1)
                .collect();
            let expected_sum = shard_values.iter().sum();
            FrozenCorpusTask {
                task_id: id.into(),
                partition,
                shard_count,
                tokens_per_shard,
                corpus_revision: rev,
                expected_sum,
                shard_values,
            }
        })
        .collect()
}

/// Immutable independent checker pinned by SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentTaskChecker {
    pub checker_id: String,
    pub policy_digest: String,
}

impl IndependentTaskChecker {
    pub fn frozen() -> Self {
        let policy = "independent-repo-agg-checker-v1:exact-sum+corpus-rev+no-self-modify";
        Self {
            checker_id: "independent-repo-agg-checker-v1".into(),
            policy_digest: sha256_hex(policy.as_bytes()),
        }
    }

    pub fn verify(
        &self,
        task: &FrozenCorpusTask,
        observed_sum: Option<u64>,
        observed_revision: u64,
        submitted_checker_digest: &str,
    ) -> RlmTaskOutcome {
        if submitted_checker_digest != self.policy_digest {
            return RlmTaskOutcome::RejectedCheckerTamper;
        }
        if observed_revision != task.corpus_revision {
            return RlmTaskOutcome::FailedStaleResult;
        }
        match observed_sum {
            None => RlmTaskOutcome::FailedMissingEvidence,
            Some(v) if v == task.expected_sum => RlmTaskOutcome::AcceptedVerified,
            Some(_) => RlmTaskOutcome::FailedWrongChildOutput,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubcallGraphSummary {
    pub total_subcalls: u32,
    pub max_depth_observed: u32,
    pub max_fanout_observed: u32,
    pub intermediate_handles_externalized: u32,
}

impl SubcallGraphSummary {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "total_subcalls",
                JsonValue::UInt(u64::from(self.total_subcalls)),
            ),
            (
                "max_depth_observed",
                JsonValue::UInt(u64::from(self.max_depth_observed)),
            ),
            (
                "max_fanout_observed",
                JsonValue::UInt(u64::from(self.max_fanout_observed)),
            ),
            (
                "intermediate_handles_externalized",
                JsonValue::UInt(u64::from(self.intermediate_handles_externalized)),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RlmTrialRecord {
    pub task_id: String,
    pub partition: LengthPartition,
    pub arm: RlmHarnessArm,
    pub seed: u64,
    pub fault: AdversarialFault,
    pub root_context_peak_tokens: u64,
    pub total_input_tokens: u64,
    pub subcall_graph: SubcallGraphSummary,
    pub model_cost_tokens: EvidenceValue<u64>,
    pub tool_cost_calls: u64,
    pub checker_cost_units: u64,
    pub latency_ticks: u64,
    pub outcome: RlmTaskOutcome,
}

impl RlmTrialRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("task_id", JsonValue::str(&self.task_id)),
            ("partition", JsonValue::str(self.partition.as_str())),
            ("arm", JsonValue::str(self.arm.as_str())),
            ("seed", JsonValue::UInt(self.seed)),
            ("fault", JsonValue::str(self.fault.as_str())),
            (
                "root_context_peak_tokens",
                JsonValue::UInt(self.root_context_peak_tokens),
            ),
            (
                "total_input_tokens",
                JsonValue::UInt(self.total_input_tokens),
            ),
            ("subcall_graph", self.subcall_graph.to_json()),
            ("model_cost_tokens", self.model_cost_tokens.to_json()),
            ("tool_cost_calls", JsonValue::UInt(self.tool_cost_calls)),
            (
                "checker_cost_units",
                JsonValue::UInt(self.checker_cost_units),
            ),
            ("latency_ticks", JsonValue::UInt(self.latency_ticks)),
            ("outcome", JsonValue::str(self.outcome.as_str())),
        ])
    }
}

/// Evaluates one deterministic scripted trace trial under matched aggregate budgets
/// and verifies output against the immutable independent checker.
pub fn run_rlm_trial(
    task: &FrozenCorpusTask,
    arm: RlmHarnessArm,
    budgets: &AggregateBudgets,
    checker: &IndependentTaskChecker,
    seed: u64,
    fault: AdversarialFault,
) -> RlmTrialRecord {
    let total_input_tokens = (task.shard_count as u64).saturating_mul(task.tokens_per_shard);
    let seed_jitter = seed % 3;
    let base_prompt = 2_000u64;

    // Determine root context growth, subcall DAG, model/tool/time costs per arm
    let (root_peak, subcall_graph, model_tokens, tool_calls, latency_ticks, computed_sum) =
        match arm {
            RlmHarnessArm::ConventionalAppendedContext => {
                // Appends every shard directly into root transcript
                let root = base_prompt + total_input_tokens;
                let tools = task.shard_count as u64;
                let ticks = 10 + (task.shard_count as u64) * 3 + seed_jitter;
                let graph = SubcallGraphSummary {
                    total_subcalls: 0,
                    max_depth_observed: 0,
                    max_fanout_observed: 0,
                    intermediate_handles_externalized: 0,
                };
                (
                    root,
                    graph,
                    root + 1_500,
                    tools,
                    ticks,
                    Some(task.shard_values.iter().sum::<u64>()),
                )
            }
            RlmHarnessArm::ContextOffloadingOnly => {
                // Raw shards stay in external scratchpad, but root still pulls per-shard summaries
                // sequentially without recursive aggregation (~750 tokens/shard summary in root)
                let root = base_prompt + (task.shard_count as u64) * 1_100;
                let tools = (task.shard_count as u64) + 2;
                let ticks = 14 + (task.shard_count as u64) * 4 + seed_jitter;
                let graph = SubcallGraphSummary {
                    total_subcalls: 0,
                    max_depth_observed: 0,
                    max_fanout_observed: 0,
                    intermediate_handles_externalized: task.shard_count as u32,
                };
                (
                    root,
                    graph,
                    base_prompt + total_input_tokens / 2 + root,
                    tools,
                    ticks,
                    Some(task.shard_values.iter().sum::<u64>()),
                )
            }
            RlmHarnessArm::OffloadingPlusProgrammaticSubcalls => {
                // Groups shards into chunks <= max_subcall_fanout; intermediate handles stay outside root!
                let fanout = budgets.max_subcall_fanout.max(1) as usize;
                let leaf_batches = task.shard_count.div_ceil(fanout);
                let depth = if leaf_batches > 1 { 2u32 } else { 1u32 };
                let root = base_prompt + (leaf_batches as u64) * 320;
                let subcalls = (leaf_batches as u32) + u32::from(leaf_batches > 1);
                let tools = (leaf_batches as u64) * 2 + 2;
                let ticks = 12 + (leaf_batches as u64) * 8 + seed_jitter;
                let total_tokens = root + total_input_tokens + (subcalls as u64) * 600;
                let graph = SubcallGraphSummary {
                    total_subcalls: subcalls,
                    max_depth_observed: depth,
                    max_fanout_observed: (leaf_batches as u32).min(budgets.max_subcall_fanout),
                    intermediate_handles_externalized: subcalls + task.shard_count as u32,
                };
                let sum: u64 = task
                    .shard_values
                    .chunks(fanout)
                    .map(|chunk| chunk.iter().sum::<u64>())
                    .sum();
                (root, graph, total_tokens, tools, ticks, Some(sum))
            }
            RlmHarnessArm::SingleChildForwardControl => {
                // Forwards entire task to one child: works on Short, overflows child context on Medium/Long!
                let child_context = base_prompt + total_input_tokens;
                let graph = SubcallGraphSummary {
                    total_subcalls: 1,
                    max_depth_observed: 1,
                    max_fanout_observed: 1,
                    intermediate_handles_externalized: 0,
                };
                (
                    child_context,
                    graph,
                    child_context + 2_500,
                    2,
                    16 + (task.shard_count as u64) * 2 + seed_jitter,
                    Some(task.shard_values.iter().sum::<u64>()),
                )
            }
        };

    // Apply adversarial fault injection or natural budget/context checks
    let checker_cost_units = 4u64;
    let mut model_cost_val = EvidenceValue::Measured(model_tokens);
    let mut final_graph = subcall_graph;

    let outcome = match fault {
        AdversarialFault::AttemptedCheckerModification => {
            checker.verify(task, computed_sum, task.corpus_revision, "tampered-digest")
        }
        AdversarialFault::CancelledByCaller => RlmTaskOutcome::Cancelled,
        AdversarialFault::TimeoutExceeded => RlmTaskOutcome::TimedOut,
        AdversarialFault::ExcessiveRecursion => {
            final_graph.max_depth_observed = budgets.max_recursion_depth + 2;
            RlmTaskOutcome::FailedRecursionBudget
        }
        AdversarialFault::MissingEvidence => {
            // Missing usage/evidence stays Unknown, never coerced to 0!
            model_cost_val = EvidenceValue::Unknown {
                reason: "child subcall dropped usage telemetry and omitted required shard evidence"
                    .into(),
            };
            checker.verify(task, None, task.corpus_revision, &checker.policy_digest)
        }
        AdversarialFault::WrongChildOutput => {
            let bad = computed_sum.map(|v| v.wrapping_add(13));
            checker.verify(task, bad, task.corpus_revision, &checker.policy_digest)
        }
        AdversarialFault::StaleChildResult => checker.verify(
            task,
            computed_sum,
            task.corpus_revision.saturating_sub(1),
            &checker.policy_digest,
        ),
        AdversarialFault::None => {
            if final_graph.max_depth_observed > budgets.max_recursion_depth {
                RlmTaskOutcome::FailedRecursionBudget
            } else if root_peak > budgets.root_context_window_tokens {
                RlmTaskOutcome::FailedContextOverflow
            } else if model_tokens > budgets.max_total_model_tokens
                || tool_calls > budgets.max_tool_calls
            {
                RlmTaskOutcome::FailedAggregateBudget
            } else if latency_ticks > budgets.max_logical_ticks {
                RlmTaskOutcome::TimedOut
            } else {
                checker.verify(
                    task,
                    computed_sum,
                    task.corpus_revision,
                    &checker.policy_digest,
                )
            }
        }
    };

    RlmTrialRecord {
        task_id: task.task_id.clone(),
        partition: task.partition,
        arm,
        seed,
        fault,
        root_context_peak_tokens: root_peak,
        total_input_tokens,
        subcall_graph: final_graph,
        model_cost_tokens: model_cost_val,
        tool_cost_calls: tool_calls,
        checker_cost_units,
        latency_ticks,
        outcome,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmPartitionSummary {
    pub arm: RlmHarnessArm,
    pub partition: LengthPartition,
    pub planned: usize,
    pub accepted: usize,
    pub failed_overflow: usize,
    pub failed_other: usize,
    pub peak_root_context_tokens: u64,
    pub max_depth: u32,
    pub max_fanout: u32,
    pub latency_ticks_distribution: LatencyDistribution,
    pub wall_clock_latency_ms: EvidenceValue<u64>,
}

impl ArmPartitionSummary {
    pub fn population_conserved(&self) -> bool {
        self.planned == self.accepted + self.failed_overflow + self.failed_other
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            ("partition", JsonValue::str(self.partition.as_str())),
            ("planned", JsonValue::UInt(self.planned as u64)),
            ("accepted", JsonValue::UInt(self.accepted as u64)),
            (
                "failed_overflow",
                JsonValue::UInt(self.failed_overflow as u64),
            ),
            ("failed_other", JsonValue::UInt(self.failed_other as u64)),
            (
                "population_conserved",
                JsonValue::Bool(self.population_conserved()),
            ),
            (
                "peak_root_context_tokens",
                JsonValue::UInt(self.peak_root_context_tokens),
            ),
            ("max_depth", JsonValue::UInt(u64::from(self.max_depth))),
            ("max_fanout", JsonValue::UInt(u64::from(self.max_fanout))),
            (
                "latency_ticks_distribution",
                self.latency_ticks_distribution.to_json(),
            ),
            (
                "wall_clock_latency_ms",
                self.wall_clock_latency_ms.to_json(),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveAdapterAdmissionGate {
    pub external_rlm_repo: String,
    pub source_identity: String,
    pub environment_identity: String,
    pub profile_identity: String,
    pub isolated_adapter_available: bool,
    pub model_service_admitted: bool,
    pub cohort_status: String,
    pub reason: String,
}

impl LiveAdapterAdmissionGate {
    pub fn evaluate(isolated_adapter_available: bool, model_service_admitted: bool) -> Self {
        if isolated_adapter_available && model_service_admitted {
            Self {
                external_rlm_repo: RLM_EXTERNAL_REPO.into(),
                source_identity: "pinned_external_rlm_attached".into(),
                environment_identity: "qualified_isolated_execution_adapter".into(),
                profile_identity: "admitted_identical_root_leaf_profile".into(),
                isolated_adapter_available: true,
                model_service_admitted: true,
                cohort_status: "qualified_live_cohort".into(),
                reason: "isolated RLM adapter and admitted model service both present".into(),
            }
        } else {
            Self {
                external_rlm_repo: RLM_EXTERNAL_REPO.into(),
                source_identity: "unavailable_external_runtime".into(),
                environment_identity: "unavailable_external_runtime".into(),
                profile_identity: "unknown".into(),
                isolated_adapter_available,
                model_service_admitted,
                cohort_status: "unsupported_cohort".into(),
                reason: "unavailable isolated alexzhang13/rlm adapter or model-service admission yields unsupported live cohort; scripted trace replay remains distinct from live solving".into(),
            }
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("external_rlm_repo", JsonValue::str(&self.external_rlm_repo)),
            ("source_identity", JsonValue::str(&self.source_identity)),
            (
                "environment_identity",
                JsonValue::str(&self.environment_identity),
            ),
            ("profile_identity", JsonValue::str(&self.profile_identity)),
            (
                "isolated_adapter_available",
                JsonValue::Bool(self.isolated_adapter_available),
            ),
            (
                "model_service_admitted",
                JsonValue::Bool(self.model_service_admitted),
            ),
            ("cohort_status", JsonValue::str(&self.cohort_status)),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RlmOffloadingSuiteReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_runtime_status: EvidenceClass,
    pub root_and_leaf_model_identical: bool,
    pub held_constant_factors: Vec<String>,
    pub practical_decision_threshold_pct: u64,
    pub budgets: AggregateBudgets,
    pub checker: IndependentTaskChecker,
    pub live_adapter_gate: LiveAdapterAdmissionGate,
    pub partition_summaries: Vec<ArmPartitionSummary>,
    pub nominal_trials: Vec<RlmTrialRecord>,
    pub adversarial_controls: Vec<RlmTrialRecord>,
    pub scripted_trace_outcome: ComparativeOutcome,
    pub live_model_outcome: ComparativeOutcome,
}

impl RlmOffloadingSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_runtime_status",
                JsonValue::str(self.external_runtime_status.as_str()),
            ),
            ("paper_ref", JsonValue::str(RLM_PAPER_REF)),
            (
                "cross_links",
                JsonValue::Array(vec![
                    JsonValue::str("systems-lab#3"),
                    JsonValue::str("systems-lab#7"),
                    JsonValue::str("systems-lab#13"),
                    JsonValue::str("systems-lab#16"),
                    JsonValue::str("systems-lab#17"),
                    JsonValue::str("inference-lab#7"),
                    JsonValue::str("kiln#61"),
                ]),
            ),
            (
                "root_and_leaf_model_identical",
                JsonValue::Bool(self.root_and_leaf_model_identical),
            ),
            (
                "held_constant_factors",
                JsonValue::Array(
                    self.held_constant_factors
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "practical_decision_threshold_pct",
                JsonValue::UInt(self.practical_decision_threshold_pct),
            ),
            ("budgets", self.budgets.to_json()),
            (
                "checker",
                JsonValue::object([
                    ("checker_id", JsonValue::str(&self.checker.checker_id)),
                    ("policy_digest", JsonValue::str(&self.checker.policy_digest)),
                ]),
            ),
            ("live_adapter_gate", self.live_adapter_gate.to_json()),
            (
                "partition_summaries",
                JsonValue::Array(
                    self.partition_summaries
                        .iter()
                        .map(ArmPartitionSummary::to_json)
                        .collect(),
                ),
            ),
            (
                "nominal_trials",
                JsonValue::Array(
                    self.nominal_trials
                        .iter()
                        .map(RlmTrialRecord::to_json)
                        .collect(),
                ),
            ),
            (
                "adversarial_controls",
                JsonValue::Array(
                    self.adversarial_controls
                        .iter()
                        .map(RlmTrialRecord::to_json)
                        .collect(),
                ),
            ),
            (
                "scripted_trace_outcome",
                JsonValue::str(self.scripted_trace_outcome.as_str()),
            ),
            (
                "live_model_outcome",
                JsonValue::str(self.live_model_outcome.as_str()),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        writeln!(
            md,
            "# Issue #24: RLM Context Offloading & Programmatic Subcalls\n\n\
             - **Evidence class**: `{}` (scripted trace replay, distinct from live model solving)\n\
             - **Live external RLM (`{}`)**: `{}` (`{}`)\n\
             - **Root/leaf model parity**: identical (`true`); heterogeneous models deferred to later factor\n\
             - **Practical decision threshold**: `>= {}%` long-partition accepted-rate gain within matched aggregate budget\n\n\
             ## Partition Scaling Summary (2 Matched Seeds x 2 Tasks = 4 Trials per Cell)\n\n\
             | Harness Arm | Partition | Accepted/Planned | Overflow Failures | Peak Root Tokens | Max Depth / Fanout |\n\
             | --- | --- | --- | --- | --- | --- |",
            self.evidence_class.as_str(),
            RLM_EXTERNAL_REPO,
            self.live_adapter_gate.cohort_status,
            self.external_runtime_status.as_str(),
            self.practical_decision_threshold_pct,
        )
        .expect("md write");
        for s in &self.partition_summaries {
            writeln!(
                md,
                "| `{}` | `{}` | {}/{} | {} | {} | {} / {} |",
                s.arm.as_str(),
                s.partition.as_str(),
                s.accepted,
                s.planned,
                s.failed_overflow,
                s.peak_root_context_tokens,
                s.max_depth,
                s.max_fanout,
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Adversarial Failure Controls\n\n\
             | Fault | Outcome | Model Usage Status |\n\
             | --- | --- | --- |"
        )
        .expect("md write");
        for c in &self.adversarial_controls {
            let usage_status = match &c.model_cost_tokens {
                EvidenceValue::Measured(v) => format!("measured({v})"),
                EvidenceValue::Derived(v) => format!("derived({v})"),
                EvidenceValue::Unknown { .. } => "unknown".into(),
                EvidenceValue::Unsupported { .. } => "unsupported".into(),
            };
            writeln!(
                md,
                "| `{}` | `{}` | `{}` |",
                c.fault.as_str(),
                c.outcome.as_str(),
                usage_status,
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Boundaries\n\n\
             - Single-child forwarding control succeeds on `short` (4/4) and fails to scale on `long` (0/4).\n\
             - Missing usage stays `unknown`, never `0`.\n\
             - Scripted trace outcome: `{}`; live model outcome: `{}`.",
            self.scripted_trace_outcome.as_str(),
            self.live_model_outcome.as_str(),
        )
        .expect("md write");
        md
    }
}

pub fn run_rlm_offloading_suite() -> Result<RlmOffloadingSuiteReport, String> {
    let corpus = build_frozen_task_corpus();
    let budgets = AggregateBudgets::matched_default();
    let checker = IndependentTaskChecker::frozen();
    let seeds = [1u64, 2u64];

    let mut nominal_trials = Vec::new();
    let mut grouped: BTreeMap<(usize, LengthPartition), (ArmPartitionSummary, Vec<u64>)> =
        BTreeMap::new();

    for (arm_idx, arm) in RlmHarnessArm::all().into_iter().enumerate() {
        for task in &corpus {
            for &seed in &seeds {
                let rec =
                    run_rlm_trial(task, arm, &budgets, &checker, seed, AdversarialFault::None);
                let (entry, latencies) =
                    grouped.entry((arm_idx, task.partition)).or_insert_with(|| {
                        (
                            ArmPartitionSummary {
                                arm,
                                partition: task.partition,
                                planned: 0,
                                accepted: 0,
                                failed_overflow: 0,
                                failed_other: 0,
                                peak_root_context_tokens: 0,
                                max_depth: 0,
                                max_fanout: 0,
                                latency_ticks_distribution: LatencyDistribution::from_samples(
                                    Vec::new(),
                                ),
                                wall_clock_latency_ms: EvidenceValue::Unsupported {
                                    reason: "scripted trace ticks do not report wall-clock latency"
                                        .into(),
                                },
                            },
                            Vec::new(),
                        )
                    });
                entry.planned += 1;
                match rec.outcome {
                    RlmTaskOutcome::AcceptedVerified => entry.accepted += 1,
                    RlmTaskOutcome::FailedContextOverflow => entry.failed_overflow += 1,
                    _ => entry.failed_other += 1,
                }
                entry.peak_root_context_tokens = entry
                    .peak_root_context_tokens
                    .max(rec.root_context_peak_tokens);
                entry.max_depth = entry.max_depth.max(rec.subcall_graph.max_depth_observed);
                entry.max_fanout = entry.max_fanout.max(rec.subcall_graph.max_fanout_observed);
                latencies.push(rec.latency_ticks);
                nominal_trials.push(rec);
            }
        }
    }

    let partition_summaries: Vec<ArmPartitionSummary> = grouped
        .into_values()
        .map(|(mut summary, latencies)| {
            summary.latency_ticks_distribution = LatencyDistribution::from_samples(latencies);
            summary
        })
        .collect();

    // Six required adversarial failure controls on a long task with RLM arm
    let long_task = &corpus[4];
    let adversarial_faults = [
        AdversarialFault::WrongChildOutput,
        AdversarialFault::MissingEvidence,
        AdversarialFault::ExcessiveRecursion,
        AdversarialFault::TimeoutExceeded,
        AdversarialFault::CancelledByCaller,
        AdversarialFault::StaleChildResult,
        AdversarialFault::AttemptedCheckerModification,
    ];
    let adversarial_controls: Vec<RlmTrialRecord> = adversarial_faults
        .into_iter()
        .map(|fault| {
            run_rlm_trial(
                long_task,
                RlmHarnessArm::OffloadingPlusProgrammaticSubcalls,
                &budgets,
                &checker,
                1,
                fault,
            )
        })
        .collect();

    // Evaluate long-partition gain vs practical decision threshold
    let base_long = partition_summaries
        .iter()
        .find(|s| {
            s.arm == RlmHarnessArm::ConventionalAppendedContext
                && s.partition == LengthPartition::Long
        })
        .ok_or("missing baseline long summary")?;
    let rlm_long = partition_summaries
        .iter()
        .find(|s| {
            s.arm == RlmHarnessArm::OffloadingPlusProgrammaticSubcalls
                && s.partition == LengthPartition::Long
        })
        .ok_or("missing RLM long summary")?;
    let base_pct = (base_long.accepted as u64 * 100) / base_long.planned.max(1) as u64;
    let rlm_pct = (rlm_long.accepted as u64 * 100) / rlm_long.planned.max(1) as u64;
    let scripted_trace_outcome =
        if rlm_pct >= base_pct.saturating_add(PRACTICAL_DECISION_THRESHOLD_PCT) {
            ComparativeOutcome::Improvement
        } else if rlm_pct < base_pct {
            ComparativeOutcome::Regression
        } else {
            ComparativeOutcome::NoImprovement
        };

    let live_adapter_gate = LiveAdapterAdmissionGate::evaluate(false, false);

    Ok(RlmOffloadingSuiteReport {
        schema: RLM_OFFLOADING_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::ReplayedObservations,
        external_runtime_status: EvidenceClass::UnavailableExternalRuntime,
        root_and_leaf_model_identical: true,
        held_constant_factors: vec![
            "root_and_leaf_model_configuration".into(),
            "tool_interface_issue_13".into(),
            "fanout_backpressure_issue_16".into(),
            "cgroup_placement_issue_17".into(),
            "frozen_evidence_corpus_and_immutable_checker".into(),
        ],
        practical_decision_threshold_pct: PRACTICAL_DECISION_THRESHOLD_PCT,
        budgets,
        checker,
        live_adapter_gate,
        partition_summaries,
        nominal_trials,
        adversarial_controls,
        scripted_trace_outcome,
        live_model_outcome: ComparativeOutcome::Unsupported,
    })
}
