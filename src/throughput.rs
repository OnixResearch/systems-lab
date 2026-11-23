//! Issue #3: Independently accepted whole-task throughput, total cost coverage,
//! retry/acknowledgement deduplication, paired trial evaluation, and
//! multi-request agent trace replay complete-job metrics.

use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenTaskSpec {
    pub task_id: String,
    pub task_contract_id: String,
    pub expected_check_id: String,
    pub input_digest: String,
    pub expected_answer: String,
    pub max_attempts: u32,
    pub deadline_ticks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateOutputSubmission {
    pub task_id: String,
    pub response_task_id: String,
    pub attempt_index: u32,
    pub ack_id: String,
    pub backend_claimed_success: bool,
    pub emitted_answer: Option<String>,
    pub partial: bool,
    pub checker_fault: bool,
    pub transport_outcome: SubmissionTransportState,
    pub waiting_ticks: u64,
    pub dispatch_ticks: u64,
    pub model_tool_ticks: u64,
    pub checking_ticks: u64,
    pub recovery_ticks: u64,
    pub worker_cost: EvidenceValue<u64>,
    pub service_cost: EvidenceValue<u64>,
    pub checker_cost: EvidenceValue<u64>,
    pub coordination_cost: EvidenceValue<u64>,
    pub cleanup_cost: EvidenceValue<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionTransportState {
    Delivered,
    Rejected,
    TimedOut,
    Cancelled,
    Unresolved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndependentCheckVerdict {
    Accepted,
    WrongOutput,
    PartialResult,
    StaleOrCrossedTaskIdentity,
    CheckerFailure,
}

impl IndependentCheckVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::WrongOutput => "wrong_output",
            Self::PartialResult => "partial_result",
            Self::StaleOrCrossedTaskIdentity => "stale_or_crossed_task_identity",
            Self::CheckerFailure => "checker_failure",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WholeTaskStatus {
    Accepted,
    Rejected,
    Failed,
    TimedOut,
    Cancelled,
    Unverified,
    Unresolved,
}

impl WholeTaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Unverified => "unverified",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Independent checker decoupled from the compared policy/backend's success claim.
pub fn check_independently(
    spec: &FrozenTaskSpec,
    submission: &CandidateOutputSubmission,
) -> IndependentCheckVerdict {
    if submission.checker_fault {
        return IndependentCheckVerdict::CheckerFailure;
    }
    if submission.response_task_id != spec.task_id {
        return IndependentCheckVerdict::StaleOrCrossedTaskIdentity;
    }
    if submission.partial {
        return IndependentCheckVerdict::PartialResult;
    }
    match submission.emitted_answer.as_deref() {
        Some(ans) if ans == spec.expected_answer => IndependentCheckVerdict::Accepted,
        _ => IndependentCheckVerdict::WrongOutput,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedTaskRow {
    pub task_id: String,
    pub status: WholeTaskStatus,
    pub backend_claimed_success_count: u32,
    pub independent_verdicts: Vec<IndependentCheckVerdict>,
    pub attempts_observed: u32,
    pub duplicate_acks_ignored: u32,
    pub failed_attempts_retained: u32,
    pub end_to_end_ticks: u64,
    pub known_cost_units: u64,
    pub unknown_cost_fields: usize,
}

impl EvaluatedTaskRow {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("task_id", JsonValue::str(&self.task_id)),
            ("status", JsonValue::str(self.status.as_str())),
            (
                "backend_claimed_success_count",
                JsonValue::UInt(u64::from(self.backend_claimed_success_count)),
            ),
            (
                "independent_verdicts",
                JsonValue::Array(
                    self.independent_verdicts
                        .iter()
                        .map(|v| JsonValue::str(v.as_str()))
                        .collect(),
                ),
            ),
            (
                "attempts_observed",
                JsonValue::UInt(u64::from(self.attempts_observed)),
            ),
            (
                "duplicate_acks_ignored",
                JsonValue::UInt(u64::from(self.duplicate_acks_ignored)),
            ),
            (
                "failed_attempts_retained",
                JsonValue::UInt(u64::from(self.failed_attempts_retained)),
            ),
            ("end_to_end_ticks", JsonValue::UInt(self.end_to_end_ticks)),
            ("known_cost_units", JsonValue::UInt(self.known_cost_units)),
            (
                "unknown_cost_fields",
                JsonValue::UInt(self.unknown_cost_fields as u64),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CostPerAcceptedResult {
    ExactFraction {
        known_cost_units: u64,
        accepted: usize,
    },
    PartialUnknownCost {
        known_cost_units: u64,
        accepted: usize,
        unknown_cost_fields: usize,
    },
    UndefinedZeroAccepted {
        known_cost_units: u64,
        unknown_cost_fields: usize,
    },
}

impl CostPerAcceptedResult {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::ExactFraction {
                known_cost_units,
                accepted,
            } => JsonValue::object([
                ("status", JsonValue::str("exact_fraction")),
                ("known_cost_units", JsonValue::UInt(*known_cost_units)),
                ("accepted", JsonValue::UInt(*accepted as u64)),
                (
                    "ratio",
                    JsonValue::str(format!("{known_cost_units}/{accepted}")),
                ),
            ]),
            Self::PartialUnknownCost {
                known_cost_units,
                accepted,
                unknown_cost_fields,
            } => JsonValue::object([
                ("status", JsonValue::str("partial_unknown_cost")),
                ("known_cost_units", JsonValue::UInt(*known_cost_units)),
                ("accepted", JsonValue::UInt(*accepted as u64)),
                (
                    "unknown_cost_fields",
                    JsonValue::UInt(*unknown_cost_fields as u64),
                ),
                (
                    "lower_bound_ratio",
                    JsonValue::str(format!("{known_cost_units}/{accepted}")),
                ),
            ]),
            Self::UndefinedZeroAccepted {
                known_cost_units,
                unknown_cost_fields,
            } => JsonValue::object([
                ("status", JsonValue::str("undefined_zero_accepted")),
                ("known_cost_units", JsonValue::UInt(*known_cost_units)),
                (
                    "unknown_cost_fields",
                    JsonValue::UInt(*unknown_cost_fields as u64),
                ),
            ]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WholeTaskArmSummary {
    pub arm_name: String,
    pub evidence_class: EvidenceClass,
    pub planned: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub cancelled: usize,
    pub unverified: usize,
    pub unresolved: usize,
    pub backend_self_reported_successes: u32,
    pub duplicate_acks_ignored: u32,
    pub total_failed_attempts_retained: u32,
    pub accepted_latency_sum_ticks: u64,
    pub total_known_cost_units: u64,
    pub total_unknown_cost_fields: usize,
    pub cost_per_accepted: CostPerAcceptedResult,
    pub accepted_tasks_per_measured_second: EvidenceValue<u64>,
    pub tasks: Vec<EvaluatedTaskRow>,
}

impl WholeTaskArmSummary {
    pub fn conserved(&self) -> bool {
        self.planned
            == self.accepted
                + self.rejected
                + self.failed
                + self.timed_out
                + self.cancelled
                + self.unverified
                + self.unresolved
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm_name", JsonValue::str(&self.arm_name)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            ("planned", JsonValue::UInt(self.planned as u64)),
            ("accepted", JsonValue::UInt(self.accepted as u64)),
            ("rejected", JsonValue::UInt(self.rejected as u64)),
            ("failed", JsonValue::UInt(self.failed as u64)),
            ("timed_out", JsonValue::UInt(self.timed_out as u64)),
            ("cancelled", JsonValue::UInt(self.cancelled as u64)),
            ("unverified", JsonValue::UInt(self.unverified as u64)),
            ("unresolved", JsonValue::UInt(self.unresolved as u64)),
            (
                "accepted_over_planned",
                JsonValue::str(format!("{}/{}", self.accepted, self.planned)),
            ),
            (
                "backend_self_reported_successes",
                JsonValue::UInt(u64::from(self.backend_self_reported_successes)),
            ),
            (
                "duplicate_acks_ignored",
                JsonValue::UInt(u64::from(self.duplicate_acks_ignored)),
            ),
            (
                "total_failed_attempts_retained",
                JsonValue::UInt(u64::from(self.total_failed_attempts_retained)),
            ),
            (
                "accepted_latency_sum_ticks",
                JsonValue::UInt(self.accepted_latency_sum_ticks),
            ),
            (
                "total_known_cost_units",
                JsonValue::UInt(self.total_known_cost_units),
            ),
            (
                "total_unknown_cost_fields",
                JsonValue::UInt(self.total_unknown_cost_fields as u64),
            ),
            ("cost_per_accepted", self.cost_per_accepted.to_json()),
            (
                "accepted_tasks_per_measured_second",
                self.accepted_tasks_per_measured_second.to_json(),
            ),
            (
                "tasks",
                JsonValue::Array(self.tasks.iter().map(EvaluatedTaskRow::to_json).collect()),
            ),
        ])
    }
}

/// Evaluate a frozen corpus against candidate submissions with strict
/// deduplication: duplicate responses, retries, and duplicate checker acks
/// NEVER inflate accepted count or erase failed attempt cost.
pub fn evaluate_whole_task_arm(
    arm_name: &str,
    evidence_class: EvidenceClass,
    corpus: &[FrozenTaskSpec],
    submissions: &[CandidateOutputSubmission],
    measured_elapsed_seconds: Option<u64>,
) -> Result<WholeTaskArmSummary, String> {
    if corpus.is_empty() {
        return Err("task corpus must be non-empty".into());
    }
    let mut by_task: BTreeMap<&str, Vec<&CandidateOutputSubmission>> = BTreeMap::new();
    for s in submissions {
        by_task.entry(s.task_id.as_str()).or_default().push(s);
    }

    let mut rows = Vec::with_capacity(corpus.len());
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut failed = 0usize;
    let mut timed_out = 0usize;
    let mut cancelled = 0usize;
    let mut unverified = 0usize;
    let mut unresolved = 0usize;
    let mut backend_self_reported_successes = 0u32;
    let mut duplicate_acks_ignored = 0u32;
    let mut total_failed_attempts_retained = 0u32;
    let mut accepted_latency_sum_ticks = 0u64;
    let mut total_known_cost_units = 0u64;
    let mut total_unknown_cost_fields = 0usize;

    for spec in corpus {
        let task_subs = by_task
            .get(spec.task_id.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut seen_acks: BTreeSet<&str> = BTreeSet::new();
        let mut verdicts = Vec::new();
        let mut task_accepted = false;
        let mut task_status = WholeTaskStatus::Unresolved;
        let mut task_claimed_ok = 0u32;
        let mut task_dup_acks = 0u32;
        let mut task_failed_attempts = 0u32;
        let mut task_e2e_ticks = 0u64;
        let mut task_known_cost = 0u64;
        let mut task_unknown_cost = 0usize;
        let mut attempts_observed = 0u32;

        for sub in task_subs {
            if !seen_acks.insert(sub.ack_id.as_str()) {
                task_dup_acks += 1;
                continue;
            }
            attempts_observed += 1;
            if sub.backend_claimed_success {
                task_claimed_ok += 1;
            }
            task_e2e_ticks = task_e2e_ticks.saturating_add(
                sub.waiting_ticks
                    .saturating_add(sub.dispatch_ticks)
                    .saturating_add(sub.model_tool_ticks)
                    .saturating_add(sub.checking_ticks)
                    .saturating_add(sub.recovery_ticks),
            );
            for cost_val in [
                &sub.worker_cost,
                &sub.service_cost,
                &sub.checker_cost,
                &sub.coordination_cost,
                &sub.cleanup_cost,
            ] {
                match cost_val.measured_or_derived() {
                    Some(n) => task_known_cost = task_known_cost.saturating_add(n),
                    None => task_unknown_cost += 1,
                }
            }

            match sub.transport_outcome {
                SubmissionTransportState::Rejected => {
                    task_failed_attempts += 1;
                    if !task_accepted {
                        task_status = WholeTaskStatus::Rejected;
                    }
                }
                SubmissionTransportState::TimedOut => {
                    task_failed_attempts += 1;
                    if !task_accepted {
                        task_status = WholeTaskStatus::TimedOut;
                    }
                }
                SubmissionTransportState::Cancelled => {
                    task_failed_attempts += 1;
                    if !task_accepted {
                        task_status = WholeTaskStatus::Cancelled;
                    }
                }
                SubmissionTransportState::Unresolved => {
                    task_failed_attempts += 1;
                    if !task_accepted {
                        task_status = WholeTaskStatus::Unresolved;
                    }
                }
                SubmissionTransportState::Delivered => {
                    let verdict = check_independently(spec, sub);
                    verdicts.push(verdict);
                    match verdict {
                        IndependentCheckVerdict::Accepted => {
                            if !task_accepted {
                                task_accepted = true;
                                task_status = WholeTaskStatus::Accepted;
                            } else {
                                // Duplicate accepted response on retry: never creates an extra accepted task!
                                task_dup_acks += 1;
                            }
                        }
                        IndependentCheckVerdict::CheckerFailure => {
                            task_failed_attempts += 1;
                            if !task_accepted {
                                task_status = WholeTaskStatus::Unverified;
                            }
                        }
                        IndependentCheckVerdict::WrongOutput
                        | IndependentCheckVerdict::PartialResult
                        | IndependentCheckVerdict::StaleOrCrossedTaskIdentity => {
                            task_failed_attempts += 1;
                            if !task_accepted {
                                task_status = WholeTaskStatus::Failed;
                            }
                        }
                    }
                }
            }
        }

        match task_status {
            WholeTaskStatus::Accepted => {
                accepted += 1;
                accepted_latency_sum_ticks =
                    accepted_latency_sum_ticks.saturating_add(task_e2e_ticks);
            }
            WholeTaskStatus::Rejected => rejected += 1,
            WholeTaskStatus::Failed => failed += 1,
            WholeTaskStatus::TimedOut => timed_out += 1,
            WholeTaskStatus::Cancelled => cancelled += 1,
            WholeTaskStatus::Unverified => unverified += 1,
            WholeTaskStatus::Unresolved => unresolved += 1,
        }
        backend_self_reported_successes += task_claimed_ok;
        duplicate_acks_ignored += task_dup_acks;
        total_failed_attempts_retained += task_failed_attempts;
        total_known_cost_units = total_known_cost_units.saturating_add(task_known_cost);
        total_unknown_cost_fields += task_unknown_cost;

        rows.push(EvaluatedTaskRow {
            task_id: spec.task_id.clone(),
            status: task_status,
            backend_claimed_success_count: task_claimed_ok,
            independent_verdicts: verdicts,
            attempts_observed,
            duplicate_acks_ignored: task_dup_acks,
            failed_attempts_retained: task_failed_attempts,
            end_to_end_ticks: task_e2e_ticks,
            known_cost_units: task_known_cost,
            unknown_cost_fields: task_unknown_cost,
        });
    }

    let cost_per_accepted = if accepted == 0 {
        CostPerAcceptedResult::UndefinedZeroAccepted {
            known_cost_units: total_known_cost_units,
            unknown_cost_fields: total_unknown_cost_fields,
        }
    } else if total_unknown_cost_fields > 0 {
        CostPerAcceptedResult::PartialUnknownCost {
            known_cost_units: total_known_cost_units,
            accepted,
            unknown_cost_fields: total_unknown_cost_fields,
        }
    } else {
        CostPerAcceptedResult::ExactFraction {
            known_cost_units: total_known_cost_units,
            accepted,
        }
    };

    let accepted_tasks_per_measured_second = if evidence_class.permits_physical_throughput_claim() {
        match measured_elapsed_seconds {
            Some(sec) if sec > 0 => EvidenceValue::Derived((accepted as u64) / sec),
            _ => EvidenceValue::Unknown {
                reason: "missing positive physical measured interval".into(),
            },
        }
    } else {
        EvidenceValue::Unsupported {
                reason: "physical throughput requires qualified live_measurement; logical ticks never become tasks/second".into(),
            }
    };

    let summary = WholeTaskArmSummary {
        arm_name: arm_name.into(),
        evidence_class,
        planned: corpus.len(),
        accepted,
        rejected,
        failed,
        timed_out,
        cancelled,
        unverified,
        unresolved,
        backend_self_reported_successes,
        duplicate_acks_ignored,
        total_failed_attempts_retained,
        accepted_latency_sum_ticks,
        total_known_cost_units,
        total_unknown_cost_fields,
        cost_per_accepted,
        accepted_tasks_per_measured_second,
        tasks: rows,
    };
    if !summary.conserved() {
        return Err("whole-task population conservation failed".into());
    }
    Ok(summary)
}

// ---------------------------------------------------------------------------
// NVIDIA TensorRT-LLM Agent Trace Replay & Complete-Job Metrics (#3)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceEvidenceClass {
    OpenLoopScriptedReplay,
    ClosedLoopExecution,
    IndependentTaskChecking,
}

impl TraceEvidenceClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenLoopScriptedReplay => "open_loop_scripted_replay",
            Self::ClosedLoopExecution => "closed_loop_execution",
            Self::IndependentTaskChecking => "independent_task_checking",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentTraceStep {
    pub step_id: String,
    pub depends_on: Vec<String>,
    pub expected_branch_token: Option<String>,
    pub actual_branch_token: Option<String>,
    pub tool_delay_ticks: u64,
    pub service_ticks: u64,
    pub prompt_tokens: u64,
    pub output_tokens: u64,
    pub prefix_reused_tokens: u64,
    pub dropped: bool,
    pub duplicate_request: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentTraceJob {
    pub job_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub trace_class: TraceEvidenceClass,
    pub required_branch_ids: Vec<String>,
    pub steps: Vec<AgentTraceStep>,
    pub independent_check_passed: Option<bool>,
    pub premature_completion_claimed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentJobOutcome {
    AcceptedJob,
    IncompatibleBranchDivergence,
    MissingBranch,
    DroppedRequest,
    PrematureCompletionRejected,
    WrongAnswerRejected,
    CheckerFailureUnverified,
    ReplayWorkloadOnlyUnchecked,
}

impl AgentJobOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedJob => "accepted_job",
            Self::IncompatibleBranchDivergence => "incompatible_branch_divergence",
            Self::MissingBranch => "missing_branch",
            Self::DroppedRequest => "dropped_request",
            Self::PrematureCompletionRejected => "premature_completion_rejected",
            Self::WrongAnswerRejected => "wrong_answer_rejected",
            Self::CheckerFailureUnverified => "checker_failure_unverified",
            Self::ReplayWorkloadOnlyUnchecked => "replay_workload_only_unchecked",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedAgentJob {
    pub job_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub trace_class: TraceEvidenceClass,
    pub outcome: AgentJobOutcome,
    pub accepted_jobs_delta: u32,
    pub service_requests_executed: u32,
    pub duplicate_requests_detected: u32,
    pub total_tokens: u64,
    pub prefix_reused_tokens: u64,
    pub whole_job_latency_ticks: u64,
}

impl EvaluatedAgentJob {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("job_id", JsonValue::str(&self.job_id)),
            ("task_id", JsonValue::str(&self.task_id)),
            ("attempt_id", JsonValue::str(&self.attempt_id)),
            ("trace_class", JsonValue::str(self.trace_class.as_str())),
            ("outcome", JsonValue::str(self.outcome.as_str())),
            (
                "accepted_jobs_delta",
                JsonValue::UInt(u64::from(self.accepted_jobs_delta)),
            ),
            (
                "service_requests_executed",
                JsonValue::UInt(u64::from(self.service_requests_executed)),
            ),
            (
                "duplicate_requests_detected",
                JsonValue::UInt(u64::from(self.duplicate_requests_detected)),
            ),
            ("total_tokens", JsonValue::UInt(self.total_tokens)),
            (
                "prefix_reused_tokens",
                JsonValue::UInt(self.prefix_reused_tokens),
            ),
            (
                "whole_job_latency_ticks",
                JsonValue::UInt(self.whole_job_latency_ticks),
            ),
        ])
    }
}

/// Evaluate a multi-request agent job:
/// - Never counts individual requests as accepted jobs (at most 1 accepted job per Job).
/// - Rejects silent reuse of incompatible scripted branches when content diverges.
/// - Rejects missing branches, dropped requests, premature job completion, wrong answers,
///   and checker failures.
/// - Distinguishes open-loop replay (serving workload only) from independently checked jobs.
pub fn evaluate_agent_trace_job(job: &AgentTraceJob) -> EvaluatedAgentJob {
    let mut step_ids = BTreeSet::new();
    let mut total_tokens = 0u64;
    let mut prefix_reused_tokens = 0u64;
    let mut whole_job_latency_ticks = 0u64;
    let mut service_requests_executed = 0u32;
    let mut duplicate_requests_detected = 0u32;
    let mut branch_diverged = false;
    let mut dropped_request = false;

    for step in &job.steps {
        step_ids.insert(step.step_id.as_str());
        if step.duplicate_request {
            duplicate_requests_detected += 1;
            continue;
        }
        service_requests_executed += 1;
        total_tokens = total_tokens
            .saturating_add(step.prompt_tokens)
            .saturating_add(step.output_tokens);
        prefix_reused_tokens = prefix_reused_tokens.saturating_add(step.prefix_reused_tokens);
        whole_job_latency_ticks = whole_job_latency_ticks
            .saturating_add(step.tool_delay_ticks)
            .saturating_add(step.service_ticks);
        if step.dropped {
            dropped_request = true;
        }
        if let (Some(expected), Some(actual)) = (
            step.expected_branch_token.as_deref(),
            step.actual_branch_token.as_deref(),
        ) {
            if expected != actual {
                branch_diverged = true;
            }
        }
    }

    let missing_branch = job
        .required_branch_ids
        .iter()
        .any(|req| !step_ids.contains(req.as_str()));

    let outcome = if branch_diverged {
        AgentJobOutcome::IncompatibleBranchDivergence
    } else if missing_branch {
        AgentJobOutcome::MissingBranch
    } else if dropped_request {
        AgentJobOutcome::DroppedRequest
    } else if job.premature_completion_claimed {
        AgentJobOutcome::PrematureCompletionRejected
    } else if job.trace_class == TraceEvidenceClass::OpenLoopScriptedReplay {
        AgentJobOutcome::ReplayWorkloadOnlyUnchecked
    } else {
        match job.independent_check_passed {
            Some(true) => AgentJobOutcome::AcceptedJob,
            Some(false) => AgentJobOutcome::WrongAnswerRejected,
            None => AgentJobOutcome::CheckerFailureUnverified,
        }
    };

    EvaluatedAgentJob {
        job_id: job.job_id.clone(),
        task_id: job.task_id.clone(),
        attempt_id: job.attempt_id.clone(),
        trace_class: job.trace_class,
        outcome,
        accepted_jobs_delta: u32::from(outcome == AgentJobOutcome::AcceptedJob),
        service_requests_executed,
        duplicate_requests_detected,
        total_tokens,
        prefix_reused_tokens,
        whole_job_latency_ticks,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThroughputSuiteReport {
    pub baseline_arm: WholeTaskArmSummary,
    pub candidate_arm: WholeTaskArmSummary,
    pub zero_accepted_control: WholeTaskArmSummary,
    pub agent_trace_jobs: Vec<EvaluatedAgentJob>,
    pub practical_threshold_min_accepted_delta: usize,
    pub comparative_outcome: ComparativeOutcome,
}

struct SubFixture<'a> {
    task_id: &'a str,
    response_task_id: &'a str,
    attempt_index: u32,
    ack_id: &'a str,
    emitted_answer: Option<&'a str>,
    partial: bool,
    checker_fault: bool,
    transport_outcome: SubmissionTransportState,
    unknown_service_cost: bool,
}

fn sub(cfg: SubFixture<'_>) -> CandidateOutputSubmission {
    CandidateOutputSubmission {
        task_id: cfg.task_id.into(),
        response_task_id: cfg.response_task_id.into(),
        attempt_index: cfg.attempt_index,
        ack_id: cfg.ack_id.into(),
        backend_claimed_success: matches!(
            cfg.transport_outcome,
            SubmissionTransportState::Delivered
        ),
        emitted_answer: cfg.emitted_answer.map(String::from),
        partial: cfg.partial,
        checker_fault: cfg.checker_fault,
        transport_outcome: cfg.transport_outcome,
        waiting_ticks: 2,
        dispatch_ticks: 1,
        model_tool_ticks: 4,
        checking_ticks: 1,
        recovery_ticks: 0,
        worker_cost: EvidenceValue::Measured(5),
        service_cost: if cfg.unknown_service_cost {
            EvidenceValue::Unknown {
                reason: "backend billing counter absent; never coerced to 0".into(),
            }
        } else {
            EvidenceValue::Measured(10)
        },
        checker_cost: EvidenceValue::Measured(2),
        coordination_cost: EvidenceValue::Measured(1),
        cleanup_cost: EvidenceValue::Measured(1),
    }
}

pub fn run_throughput_suite() -> Result<ThroughputSuiteReport, String> {
    let corpus = vec![
        FrozenTaskSpec {
            task_id: "wt-0".into(),
            task_contract_id: "kiln#46-acceptance-contract-v1".into(),
            expected_check_id: "check-eq-0".into(),
            input_digest: "in-0".into(),
            expected_answer: "ans-0".into(),
            max_attempts: 3,
            deadline_ticks: 30,
        },
        FrozenTaskSpec {
            task_id: "wt-1".into(),
            task_contract_id: "kiln#46-acceptance-contract-v1".into(),
            expected_check_id: "check-eq-1".into(),
            input_digest: "in-1".into(),
            expected_answer: "ans-1".into(),
            max_attempts: 3,
            deadline_ticks: 30,
        },
        FrozenTaskSpec {
            task_id: "wt-2".into(),
            task_contract_id: "kiln#46-acceptance-contract-v1".into(),
            expected_check_id: "check-eq-2".into(),
            input_digest: "in-2".into(),
            expected_answer: "ans-2".into(),
            max_attempts: 3,
            deadline_ticks: 30,
        },
        FrozenTaskSpec {
            task_id: "wt-3".into(),
            task_contract_id: "kiln#46-acceptance-contract-v1".into(),
            expected_check_id: "check-eq-3".into(),
            input_digest: "in-3".into(),
            expected_answer: "ans-3".into(),
            max_attempts: 3,
            deadline_ticks: 30,
        },
        FrozenTaskSpec {
            task_id: "wt-4".into(),
            task_contract_id: "kiln#46-acceptance-contract-v1".into(),
            expected_check_id: "check-eq-4".into(),
            input_digest: "in-4".into(),
            expected_answer: "ans-4".into(),
            max_attempts: 3,
            deadline_ticks: 30,
        },
        FrozenTaskSpec {
            task_id: "wt-5".into(),
            task_contract_id: "kiln#46-acceptance-contract-v1".into(),
            expected_check_id: "check-eq-5".into(),
            input_digest: "in-5".into(),
            expected_answer: "ans-5".into(),
            max_attempts: 3,
            deadline_ticks: 30,
        },
        FrozenTaskSpec {
            task_id: "wt-6".into(),
            task_contract_id: "kiln#46-acceptance-contract-v1".into(),
            expected_check_id: "check-eq-6".into(),
            input_digest: "in-6".into(),
            expected_answer: "ans-6".into(),
            max_attempts: 3,
            deadline_ticks: 30,
        },
    ];

    let delivered = |task_id: &'static str,
                     response_task_id: &'static str,
                     attempt_index: u32,
                     ack_id: &'static str,
                     emitted_answer: Option<&'static str>| {
        SubFixture {
            task_id,
            response_task_id,
            attempt_index,
            ack_id,
            emitted_answer,
            partial: false,
            checker_fault: false,
            transport_outcome: SubmissionTransportState::Delivered,
            unknown_service_cost: false,
        }
    };

    let baseline_subs = vec![
        // wt-0: first attempt wrong output, retry succeeds + duplicate ack ignored!
        sub(delivered("wt-0", "wt-0", 1, "b-0-1", Some("wrong"))),
        sub(delivered("wt-0", "wt-0", 2, "b-0-2", Some("ans-0"))),
        sub(delivered("wt-0", "wt-0", 2, "b-0-2", Some("ans-0"))),
        // wt-1: partial result -> Failed (even though backend claimed success!)
        sub(SubFixture {
            partial: true,
            ..delivered("wt-1", "wt-1", 1, "b-1-1", Some("ans-1"))
        }),
        // wt-2: crossed task identity -> Failed
        sub(delivered("wt-2", "wt-999", 1, "b-2-1", Some("ans-2"))),
        // wt-3: checker failure -> Unverified
        sub(SubFixture {
            checker_fault: true,
            unknown_service_cost: true,
            ..delivered("wt-3", "wt-3", 1, "b-3-1", Some("ans-3"))
        }),
        // wt-4: rejected
        sub(SubFixture {
            transport_outcome: SubmissionTransportState::Rejected,
            ..delivered("wt-4", "wt-4", 1, "b-4-1", None)
        }),
        // wt-5: timed out
        sub(SubFixture {
            transport_outcome: SubmissionTransportState::TimedOut,
            ..delivered("wt-5", "wt-5", 1, "b-5-1", None)
        }),
        // wt-6: cancelled
        sub(SubFixture {
            transport_outcome: SubmissionTransportState::Cancelled,
            ..delivered("wt-6", "wt-6", 1, "b-6-1", None)
        }),
    ];

    let candidate_subs = vec![
        sub(delivered("wt-0", "wt-0", 1, "c-0-1", Some("ans-0"))),
        // Duplicate response with different ack_id on retry must STILL not create 2 accepted tasks!
        sub(delivered("wt-0", "wt-0", 2, "c-0-dup", Some("ans-0"))),
        sub(delivered("wt-1", "wt-1", 1, "c-1-1", Some("ans-1"))),
        sub(delivered("wt-2", "wt-2", 1, "c-2-1", Some("ans-2"))),
        sub(SubFixture {
            checker_fault: true,
            unknown_service_cost: true,
            ..delivered("wt-3", "wt-3", 1, "c-3-1", Some("ans-3"))
        }),
        sub(delivered("wt-4", "wt-4", 1, "c-4-1", Some("wrong"))),
        sub(SubFixture {
            transport_outcome: SubmissionTransportState::TimedOut,
            ..delivered("wt-5", "wt-5", 1, "c-5-1", None)
        }),
        sub(SubFixture {
            transport_outcome: SubmissionTransportState::Unresolved,
            ..delivered("wt-6", "wt-6", 1, "c-6-1", None)
        }),
    ];

    let zero_subs = vec![sub(SubFixture {
        unknown_service_cost: true,
        ..delivered("wt-0", "wt-0", 1, "z-0-1", Some("wrong"))
    })];

    let baseline_arm = evaluate_whole_task_arm(
        "baseline-fixed",
        EvidenceClass::BoundedContractHarness,
        &corpus,
        &baseline_subs,
        None,
    )?;
    let candidate_arm = evaluate_whole_task_arm(
        "candidate-capacity-aware",
        EvidenceClass::BoundedContractHarness,
        &corpus,
        &candidate_subs,
        None,
    )?;
    let zero_accepted_control = evaluate_whole_task_arm(
        "zero-accepted-control",
        EvidenceClass::BoundedContractHarness,
        &corpus[..1],
        &zero_subs,
        None,
    )?;

    // Multi-request agent trace replay suite (TensorRT-LLM blog27 profile)
    let jobs = vec![
        AgentTraceJob {
            job_id: "job-accepted-3req".into(),
            task_id: "wt-0".into(),
            attempt_id: "att-0".into(),
            trace_class: TraceEvidenceClass::IndependentTaskChecking,
            required_branch_ids: vec!["s1".into(), "s2".into(), "s3".into()],
            steps: vec![
                AgentTraceStep {
                    step_id: "s1".into(),
                    depends_on: vec![],
                    expected_branch_token: Some("plan".into()),
                    actual_branch_token: Some("plan".into()),
                    tool_delay_ticks: 1,
                    service_ticks: 2,
                    prompt_tokens: 100,
                    output_tokens: 40,
                    prefix_reused_tokens: 0,
                    dropped: false,
                    duplicate_request: false,
                },
                AgentTraceStep {
                    step_id: "s2".into(),
                    depends_on: vec!["s1".into()],
                    expected_branch_token: Some("tool".into()),
                    actual_branch_token: Some("tool".into()),
                    tool_delay_ticks: 3,
                    service_ticks: 2,
                    prompt_tokens: 160,
                    output_tokens: 50,
                    prefix_reused_tokens: 100,
                    dropped: false,
                    duplicate_request: false,
                },
                AgentTraceStep {
                    step_id: "s3".into(),
                    depends_on: vec!["s2".into()],
                    expected_branch_token: None,
                    actual_branch_token: None,
                    tool_delay_ticks: 0,
                    service_ticks: 2,
                    prompt_tokens: 220,
                    output_tokens: 30,
                    prefix_reused_tokens: 160,
                    dropped: false,
                    duplicate_request: false,
                },
            ],
            independent_check_passed: Some(true),
            premature_completion_claimed: false,
        },
        AgentTraceJob {
            job_id: "job-open-loop-replay-only".into(),
            task_id: "wt-1".into(),
            attempt_id: "att-1".into(),
            trace_class: TraceEvidenceClass::OpenLoopScriptedReplay,
            required_branch_ids: vec!["s1".into()],
            steps: vec![AgentTraceStep {
                step_id: "s1".into(),
                depends_on: vec![],
                expected_branch_token: None,
                actual_branch_token: None,
                tool_delay_ticks: 1,
                service_ticks: 2,
                prompt_tokens: 100,
                output_tokens: 40,
                prefix_reused_tokens: 0,
                dropped: false,
                duplicate_request: false,
            }],
            independent_check_passed: Some(true),
            premature_completion_claimed: false,
        },
        AgentTraceJob {
            job_id: "job-diverged-branch-control".into(),
            task_id: "wt-2".into(),
            attempt_id: "att-2".into(),
            trace_class: TraceEvidenceClass::ClosedLoopExecution,
            required_branch_ids: vec!["s1".into()],
            steps: vec![AgentTraceStep {
                step_id: "s1".into(),
                depends_on: vec![],
                expected_branch_token: Some("branch-a".into()),
                actual_branch_token: Some("branch-b-diverged".into()),
                tool_delay_ticks: 1,
                service_ticks: 2,
                prompt_tokens: 80,
                output_tokens: 20,
                prefix_reused_tokens: 0,
                dropped: false,
                duplicate_request: false,
            }],
            independent_check_passed: Some(true),
            premature_completion_claimed: false,
        },
        AgentTraceJob {
            job_id: "job-missing-branch-control".into(),
            task_id: "wt-3".into(),
            attempt_id: "att-3".into(),
            trace_class: TraceEvidenceClass::IndependentTaskChecking,
            required_branch_ids: vec!["s1".into(), "s2-sync".into()],
            steps: vec![AgentTraceStep {
                step_id: "s1".into(),
                depends_on: vec![],
                expected_branch_token: None,
                actual_branch_token: None,
                tool_delay_ticks: 1,
                service_ticks: 2,
                prompt_tokens: 80,
                output_tokens: 20,
                prefix_reused_tokens: 0,
                dropped: false,
                duplicate_request: false,
            }],
            independent_check_passed: Some(true),
            premature_completion_claimed: false,
        },
        AgentTraceJob {
            job_id: "job-dropped-and-dup-control".into(),
            task_id: "wt-4".into(),
            attempt_id: "att-4".into(),
            trace_class: TraceEvidenceClass::IndependentTaskChecking,
            required_branch_ids: vec!["s1".into()],
            steps: vec![
                AgentTraceStep {
                    step_id: "s1".into(),
                    depends_on: vec![],
                    expected_branch_token: None,
                    actual_branch_token: None,
                    tool_delay_ticks: 0,
                    service_ticks: 2,
                    prompt_tokens: 80,
                    output_tokens: 20,
                    prefix_reused_tokens: 0,
                    dropped: true,
                    duplicate_request: false,
                },
                AgentTraceStep {
                    step_id: "s1".into(),
                    depends_on: vec![],
                    expected_branch_token: None,
                    actual_branch_token: None,
                    tool_delay_ticks: 0,
                    service_ticks: 2,
                    prompt_tokens: 80,
                    output_tokens: 20,
                    prefix_reused_tokens: 0,
                    dropped: false,
                    duplicate_request: true,
                },
            ],
            independent_check_passed: Some(true),
            premature_completion_claimed: false,
        },
        AgentTraceJob {
            job_id: "job-premature-completion-control".into(),
            task_id: "wt-5".into(),
            attempt_id: "att-5".into(),
            trace_class: TraceEvidenceClass::IndependentTaskChecking,
            required_branch_ids: vec!["s1".into()],
            steps: vec![AgentTraceStep {
                step_id: "s1".into(),
                depends_on: vec![],
                expected_branch_token: None,
                actual_branch_token: None,
                tool_delay_ticks: 0,
                service_ticks: 1,
                prompt_tokens: 50,
                output_tokens: 10,
                prefix_reused_tokens: 0,
                dropped: false,
                duplicate_request: false,
            }],
            independent_check_passed: Some(true),
            premature_completion_claimed: true,
        },
        AgentTraceJob {
            job_id: "job-wrong-answer-control".into(),
            task_id: "wt-6".into(),
            attempt_id: "att-6".into(),
            trace_class: TraceEvidenceClass::IndependentTaskChecking,
            required_branch_ids: vec!["s1".into()],
            steps: vec![AgentTraceStep {
                step_id: "s1".into(),
                depends_on: vec![],
                expected_branch_token: None,
                actual_branch_token: None,
                tool_delay_ticks: 0,
                service_ticks: 2,
                prompt_tokens: 50,
                output_tokens: 10,
                prefix_reused_tokens: 0,
                dropped: false,
                duplicate_request: false,
            }],
            independent_check_passed: Some(false),
            premature_completion_claimed: false,
        },
        AgentTraceJob {
            job_id: "job-checker-failure-control".into(),
            task_id: "wt-6".into(),
            attempt_id: "att-7".into(),
            trace_class: TraceEvidenceClass::IndependentTaskChecking,
            required_branch_ids: vec!["s1".into()],
            steps: vec![AgentTraceStep {
                step_id: "s1".into(),
                depends_on: vec![],
                expected_branch_token: None,
                actual_branch_token: None,
                tool_delay_ticks: 0,
                service_ticks: 2,
                prompt_tokens: 50,
                output_tokens: 10,
                prefix_reused_tokens: 0,
                dropped: false,
                duplicate_request: false,
            }],
            independent_check_passed: None,
            premature_completion_claimed: false,
        },
    ];
    let agent_trace_jobs: Vec<_> = jobs.iter().map(evaluate_agent_trace_job).collect();

    let practical_threshold_min_accepted_delta = 2;
    let comparative_outcome = if candidate_arm.accepted
        >= baseline_arm.accepted + practical_threshold_min_accepted_delta
    {
        // Contract harness proves harness delta only; physical useful throughput remains gated on live runs.
        ComparativeOutcome::Inconclusive
    } else {
        ComparativeOutcome::NoImprovement
    };

    Ok(ThroughputSuiteReport {
        baseline_arm,
        candidate_arm,
        zero_accepted_control,
        agent_trace_jobs,
        practical_threshold_min_accepted_delta,
        comparative_outcome,
    })
}

impl ThroughputSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str("systems-lab.issue3.throughput.v1")),
            (
                "evidence_class",
                JsonValue::str(EvidenceClass::BoundedContractHarness.as_str()),
            ),
            ("baseline_arm", self.baseline_arm.to_json()),
            ("candidate_arm", self.candidate_arm.to_json()),
            (
                "zero_accepted_control",
                self.zero_accepted_control.to_json(),
            ),
            (
                "agent_trace_jobs",
                JsonValue::Array(
                    self.agent_trace_jobs
                        .iter()
                        .map(EvaluatedAgentJob::to_json)
                        .collect(),
                ),
            ),
            (
                "practical_threshold_min_accepted_delta",
                JsonValue::UInt(self.practical_threshold_min_accepted_delta as u64),
            ),
            (
                "comparative_outcome",
                JsonValue::str(self.comparative_outcome.as_str()),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #3: Independently Accepted Whole-Task Throughput & Total Cost Report\n\n\
             - **Evidence class**: `bounded_contract_harness` (no physical `tasks/second` reported)\n\
             - **Independent checker**: decoupled from backend self-reported success\n\n\
             | Arm | Accepted/Planned | Backend claimed ok | Failed | Unverified | Rejected/TO/Cancel/Unres | Dup acks ignored | Unknown cost fields |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for arm in [
            &self.baseline_arm,
            &self.candidate_arm,
            &self.zero_accepted_control,
        ] {
            out.push_str(&format!(
                "| `{}` | {}/{} | {} | {} | {} | {}/{}/{}/{} | {} | {} |\n",
                arm.arm_name,
                arm.accepted,
                arm.planned,
                arm.backend_self_reported_successes,
                arm.failed,
                arm.unverified,
                arm.rejected,
                arm.timed_out,
                arm.cancelled,
                arm.unresolved,
                arm.duplicate_acks_ignored,
                arm.total_unknown_cost_fields
            ));
        }
        out.push_str("\n## Agent trace replay & complete-job controls\n\n");
        out.push_str(
            "| Job | Trace class | Outcome | Accepted jobs | Service reqs | Tokens | Prefix reused |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for j in &self.agent_trace_jobs {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} | {} | {} | {} |\n",
                j.job_id,
                j.trace_class.as_str(),
                j.outcome.as_str(),
                j.accepted_jobs_delta,
                j.service_requests_executed,
                j.total_tokens,
                j.prefix_reused_tokens
            ));
        }
        out
    }
}
