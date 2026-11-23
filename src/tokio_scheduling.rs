//! Issue #22: Compare Tokio LIFO slot and eager I/O/timer driver handoff policies
//! under matched timer/I/O/ready-burst/cooperative-CPU contention, with independent
//! accepted-result oracle, exceeded-deadline-as-failure accounting, blocking negative
//! control, observer-off vs observer-on (#19) & consumer callback preservation,
//! unavailable-treatment preservation, repeated seeds, and explicit workload decision.

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as FmtWrite;

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::sha256::sha256_hex;

pub const TOKIO_SCHEDULING_SCHEMA_V1: &str = "systems-lab.tokio-scheduling.v1";
pub const OXIDE_TOKIO_RT_REV: &str = "8469d0e7694855af0762d28e2fd15db29d23b8ba";
pub const OXIDE_TOKIO_RT_LICENSE: &str = "MPL-2.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedulerTreatment {
    TokioDefault,
    DisabledLifoOnly,
    EagerHandoffOnly,
    CombinedTreatment,
}

impl SchedulerTreatment {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TokioDefault => "tokio_default",
            Self::DisabledLifoOnly => "disabled_lifo_only",
            Self::EagerHandoffOnly => "eager_handoff_only",
            Self::CombinedTreatment => "combined_treatment",
        }
    }

    pub fn lifo_slot_enabled(self) -> bool {
        matches!(self, Self::TokioDefault | Self::EagerHandoffOnly)
    }

    pub fn eager_driver_handoff(self) -> bool {
        matches!(self, Self::EagerHandoffOnly | Self::CombinedTreatment)
    }

    pub fn requires_tokio_unstable(self) -> bool {
        !matches!(self, Self::TokioDefault)
    }

    pub fn all() -> [Self; 4] {
        [
            Self::TokioDefault,
            Self::DisabledLifoOnly,
            Self::EagerHandoffOnly,
            Self::CombinedTreatment,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreatmentAvailability {
    Available,
    Unavailable { reason: String },
}

impl TreatmentAvailability {
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Available => JsonValue::object([("status", JsonValue::str("available"))]),
            Self::Unavailable { reason } => JsonValue::object([
                ("status", JsonValue::str("unavailable")),
                ("reason", JsonValue::str(reason)),
            ]),
        }
    }
}

/// Evaluates whether a selected Tokio build exposes a requested treatment without
/// ever silently mutating the baseline cell.
pub fn evaluate_treatment_availability(
    treatment: SchedulerTreatment,
    tokio_unstable_enabled: bool,
    exposes_disable_lifo: bool,
    exposes_eager_handoff: bool,
) -> TreatmentAvailability {
    if !treatment.requires_tokio_unstable() {
        return TreatmentAvailability::Available;
    }
    if !tokio_unstable_enabled {
        return TreatmentAvailability::Unavailable {
            reason: format!(
                "{} requires cfg(tokio_unstable); recorded unavailable without changing baseline",
                treatment.as_str()
            ),
        };
    }
    if !treatment.lifo_slot_enabled() && !exposes_disable_lifo {
        return TreatmentAvailability::Unavailable {
            reason: "selected Tokio build does not expose disable_lifo_slot".into(),
        };
    }
    if treatment.eager_driver_handoff() && !exposes_eager_handoff {
        return TreatmentAvailability::Unavailable {
            reason: "selected Tokio build does not expose eager I/O/timer driver handoff".into(),
        };
    }
    TreatmentAvailability::Available
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestKind {
    TimerSensitive,
    IoReadiness,
    CompetingReadyBurst,
    CooperativeCpuQuantum,
    BlockingNegativeControl,
}

impl RequestKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TimerSensitive => "timer_sensitive",
            Self::IoReadiness => "io_readiness",
            Self::CompetingReadyBurst => "competing_ready_burst",
            Self::CooperativeCpuQuantum => "cooperative_cpu_quantum",
            Self::BlockingNegativeControl => "blocking_negative_control",
        }
    }

    pub fn needs_driver_wakeup(self) -> bool {
        matches!(self, Self::TimerSensitive | Self::IoReadiness)
    }

    pub fn prefers_lifo_chain(self) -> bool {
        matches!(self, Self::CompetingReadyBurst)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledRequest {
    pub id: String,
    pub kind: RequestKind,
    pub arrival_tick: u64,
    pub target_wakeup_tick: u64,
    pub work_quanta_ticks: u64,
    pub yield_every_ticks: u64,
    pub deadline_tick: u64,
    pub payload_seed: String,
    pub cancelled_at_tick: Option<u64>,
    pub inject_corrupt_output: bool,
}

impl ScheduledRequest {
    pub fn expected_oracle_digest(&self) -> String {
        sha256_hex(
            format!(
                "req:{}:{}:{}:{}",
                self.id,
                self.kind.as_str(),
                self.work_quanta_ticks,
                self.payload_seed
            )
            .as_bytes(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestOutcome {
    AcceptedVerified,
    DeadlineExceededFailed,
    OracleMismatchError,
    Cancelled,
    IncompleteAtHorizon,
}

impl RequestOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedVerified => "accepted_verified",
            Self::DeadlineExceededFailed => "deadline_exceeded_failed",
            Self::OracleMismatchError => "oracle_mismatch_error",
            Self::Cancelled => "cancelled",
            Self::IncompleteAtHorizon => "incomplete_at_horizon",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestRecord {
    pub id: String,
    pub kind: RequestKind,
    pub arrival_tick: u64,
    pub target_wakeup_tick: u64,
    pub woken_tick: Option<u64>,
    pub completed_tick: Option<u64>,
    pub deadline_tick: u64,
    pub timer_overshoot_ticks: Option<u64>,
    pub latency_ticks: Option<u64>,
    pub polls_executed: u64,
    pub observer_overhead_ticks: u64,
    pub oracle_verified: bool,
    pub outcome: RequestOutcome,
}

impl RequestRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("id", JsonValue::str(&self.id)),
            ("kind", JsonValue::str(self.kind.as_str())),
            ("arrival_tick", JsonValue::UInt(self.arrival_tick)),
            (
                "target_wakeup_tick",
                JsonValue::UInt(self.target_wakeup_tick),
            ),
            ("woken_tick", JsonValue::opt_u64(self.woken_tick)),
            ("completed_tick", JsonValue::opt_u64(self.completed_tick)),
            ("deadline_tick", JsonValue::UInt(self.deadline_tick)),
            (
                "timer_overshoot_ticks",
                JsonValue::opt_u64(self.timer_overshoot_ticks),
            ),
            ("latency_ticks", JsonValue::opt_u64(self.latency_ticks)),
            ("polls_executed", JsonValue::UInt(self.polls_executed)),
            (
                "observer_overhead_ticks",
                JsonValue::UInt(self.observer_overhead_ticks),
            ),
            ("oracle_verified", JsonValue::Bool(self.oracle_verified)),
            ("outcome", JsonValue::str(self.outcome.as_str())),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerWorkload {
    pub workload_id: String,
    pub seed: u64,
    pub worker_count: usize,
    pub cpu_quota_cores: u64,
    pub max_in_flight: usize,
    pub horizon_ticks: u64,
    pub non_eager_driver_poll_interval: u64,
    pub observer_enabled: bool,
    pub observer_poll_cost_ticks: u64,
    pub preserve_consumer_callbacks: bool,
    pub requests: Vec<ScheduledRequest>,
}

pub fn validate_workload(w: &SchedulerWorkload) -> Result<(), String> {
    if w.workload_id.is_empty() || w.workload_id.len() > 128 {
        return Err("workload_id must be 1..=128 chars".into());
    }
    if w.worker_count == 0 || w.worker_count > 16 {
        return Err("worker_count must be 1..=16".into());
    }
    if w.cpu_quota_cores == 0 || w.cpu_quota_cores > 64 {
        return Err("cpu_quota_cores must be 1..=64".into());
    }
    if w.max_in_flight == 0 || w.max_in_flight > 256 {
        return Err("max_in_flight must be 1..=256".into());
    }
    if w.requests.is_empty() || w.requests.len() > 256 {
        return Err("requests must be 1..=256".into());
    }
    if w.horizon_ticks == 0 || w.horizon_ticks > 20_000 {
        return Err("horizon_ticks must be 1..=20000".into());
    }
    if w.non_eager_driver_poll_interval == 0 {
        return Err("non_eager_driver_poll_interval must be >= 1".into());
    }
    let mut ids = BTreeSet::new();
    for req in &w.requests {
        if req.id.is_empty() || req.id.len() > 128 {
            return Err("request id must be 1..=128 chars".into());
        }
        if !ids.insert(&req.id) {
            return Err(format!("duplicate request id {}", req.id));
        }
        if req.target_wakeup_tick < req.arrival_tick {
            return Err(format!(
                "target_wakeup_tick ({}) < arrival_tick ({}) for request {}",
                req.target_wakeup_tick, req.arrival_tick, req.id
            ));
        }
        if req.work_quanta_ticks == 0 || req.deadline_tick < req.arrival_tick {
            return Err(format!("invalid work or deadline for request {}", req.id));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatencyDistribution {
    pub sample_count: usize,
    pub min_ticks: Option<u64>,
    pub p50_ticks: Option<u64>,
    pub p95_ticks: Option<u64>,
    pub p99_ticks: Option<u64>,
    pub max_ticks: Option<u64>,
}

impl LatencyDistribution {
    pub fn from_samples(mut values: Vec<u64>) -> Self {
        if values.is_empty() {
            return Self {
                sample_count: 0,
                min_ticks: None,
                p50_ticks: None,
                p95_ticks: None,
                p99_ticks: None,
                max_ticks: None,
            };
        }
        values.sort_unstable();
        let n = values.len();
        let at_pct = |num: usize, den: usize| -> u64 {
            let idx = (n.saturating_mul(num)).div_ceil(den).saturating_sub(1);
            values[idx.min(n - 1)]
        };
        Self {
            sample_count: n,
            min_ticks: Some(values[0]),
            p50_ticks: Some(at_pct(50, 100)),
            p95_ticks: Some(at_pct(95, 100)),
            p99_ticks: Some(at_pct(99, 100)),
            max_ticks: Some(values[n - 1]),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("sample_count", JsonValue::UInt(self.sample_count as u64)),
            ("min_ticks", JsonValue::opt_u64(self.min_ticks)),
            ("p50_ticks", JsonValue::opt_u64(self.p50_ticks)),
            ("p95_ticks", JsonValue::opt_u64(self.p95_ticks)),
            ("p99_ticks", JsonValue::opt_u64(self.p99_ticks)),
            ("max_ticks", JsonValue::opt_u64(self.max_ticks)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerCellResult {
    pub workload_id: String,
    pub seed: u64,
    pub worker_count: usize,
    pub cpu_quota_cores: u64,
    pub max_in_flight: usize,
    pub non_eager_driver_poll_interval: u64,
    pub treatment: SchedulerTreatment,
    pub availability: TreatmentAvailability,
    pub observer_enabled: bool,
    pub consumer_callbacks_preserved: bool,
    pub planned: usize,
    pub accepted_verified: usize,
    pub deadline_exceeded_failed: usize,
    pub oracle_errors: usize,
    pub cancelled: usize,
    pub incomplete: usize,
    pub backlog_remaining: usize,
    pub timer_io_planned: usize,
    pub timer_io_accepted: usize,
    pub timer_io_deadline_failed: usize,
    pub logical_cpu_work_ticks: u64,
    pub logical_observer_ticks: u64,
    pub peak_queue_depth: usize,
    pub peak_in_flight: usize,
    pub observation_end_tick: u64,
    pub latency_all_completed: LatencyDistribution,
    pub timer_io_overshoot: LatencyDistribution,
    pub wall_clock_throughput_rps: EvidenceValue<u64>,
    pub wall_clock_cpu_pct: EvidenceValue<u64>,
    pub records: Vec<RequestRecord>,
}

impl SchedulerCellResult {
    pub fn population_conserved(&self) -> bool {
        self.planned
            == self.accepted_verified
                + self.deadline_exceeded_failed
                + self.oracle_errors
                + self.cancelled
                + self.incomplete
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("workload_id", JsonValue::str(&self.workload_id)),
            ("seed", JsonValue::UInt(self.seed)),
            ("worker_count", JsonValue::UInt(self.worker_count as u64)),
            ("cpu_quota_cores", JsonValue::UInt(self.cpu_quota_cores)),
            ("max_in_flight", JsonValue::UInt(self.max_in_flight as u64)),
            ("treatment", JsonValue::str(self.treatment.as_str())),
            (
                "runtime_settings",
                JsonValue::object([
                    (
                        "lifo_slot_enabled",
                        JsonValue::Bool(self.treatment.lifo_slot_enabled()),
                    ),
                    (
                        "eager_driver_handoff",
                        JsonValue::Bool(self.treatment.eager_driver_handoff()),
                    ),
                    (
                        "non_eager_driver_poll_interval",
                        JsonValue::UInt(self.non_eager_driver_poll_interval),
                    ),
                ]),
            ),
            ("availability", self.availability.to_json()),
            ("observer_enabled", JsonValue::Bool(self.observer_enabled)),
            (
                "consumer_callbacks_preserved",
                JsonValue::Bool(self.consumer_callbacks_preserved),
            ),
            ("planned", JsonValue::UInt(self.planned as u64)),
            (
                "accepted_verified",
                JsonValue::UInt(self.accepted_verified as u64),
            ),
            (
                "deadline_exceeded_failed",
                JsonValue::UInt(self.deadline_exceeded_failed as u64),
            ),
            ("oracle_errors", JsonValue::UInt(self.oracle_errors as u64)),
            ("cancelled", JsonValue::UInt(self.cancelled as u64)),
            ("incomplete", JsonValue::UInt(self.incomplete as u64)),
            (
                "backlog_remaining",
                JsonValue::UInt(self.backlog_remaining as u64),
            ),
            (
                "population_conserved",
                JsonValue::Bool(self.population_conserved()),
            ),
            (
                "timer_io_planned",
                JsonValue::UInt(self.timer_io_planned as u64),
            ),
            (
                "timer_io_accepted",
                JsonValue::UInt(self.timer_io_accepted as u64),
            ),
            (
                "timer_io_deadline_failed",
                JsonValue::UInt(self.timer_io_deadline_failed as u64),
            ),
            (
                "logical_cpu_work_ticks",
                JsonValue::UInt(self.logical_cpu_work_ticks),
            ),
            (
                "logical_observer_ticks",
                JsonValue::UInt(self.logical_observer_ticks),
            ),
            (
                "peak_queue_depth",
                JsonValue::UInt(self.peak_queue_depth as u64),
            ),
            (
                "peak_in_flight",
                JsonValue::UInt(self.peak_in_flight as u64),
            ),
            (
                "observation_end_tick",
                JsonValue::UInt(self.observation_end_tick),
            ),
            (
                "latency_all_completed",
                self.latency_all_completed.to_json(),
            ),
            ("timer_io_overshoot", self.timer_io_overshoot.to_json()),
            (
                "wall_clock_throughput_rps",
                self.wall_clock_throughput_rps.to_json(),
            ),
            ("wall_clock_cpu_pct", self.wall_clock_cpu_pct.to_json()),
            (
                "records",
                JsonValue::Array(self.records.iter().map(RequestRecord::to_json).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
struct TaskRuntime {
    req: ScheduledRequest,
    remaining_work: u64,
    remaining_before_yield: u64,
    woken_tick: Option<u64>,
    completed_tick: Option<u64>,
    polls_executed: u64,
    observer_overhead_ticks: u64,
    oracle_verified: bool,
    state: TaskExecState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskExecState {
    NotArrived,
    WaitingDriver,
    Queued,
    Running(usize),
    Done(RequestOutcome),
}

/// Pure discrete-event multi-worker Tokio scheduler/driver simulator.
/// Models worker-local FIFO queue + optional single-slot LIFO bypass, shared
/// I/O+timer driver lock with optional eager handoff, cooperative yield quanta,
/// non-yielding blocking tasks, optional observer poll cost, and independent oracle.
pub fn simulate_tokio_scheduler(
    workload: &SchedulerWorkload,
    treatment: SchedulerTreatment,
) -> Result<SchedulerCellResult, String> {
    validate_workload(workload)?;

    let mut tasks: Vec<TaskRuntime> = workload
        .requests
        .iter()
        .cloned()
        .map(|req| {
            let yield_every = if req.kind == RequestKind::BlockingNegativeControl {
                u64::MAX
            } else {
                req.yield_every_ticks.max(1)
            };
            TaskRuntime {
                remaining_work: req.work_quanta_ticks,
                remaining_before_yield: yield_every,
                woken_tick: None,
                completed_tick: None,
                polls_executed: 0,
                observer_overhead_ticks: 0,
                oracle_verified: false,
                state: TaskExecState::NotArrived,
                req,
            }
        })
        .collect();

    let n_workers = workload.worker_count;
    let mut worker_running: Vec<Option<usize>> = vec![None; n_workers];
    let mut worker_lifo: Vec<Option<usize>> = vec![None; n_workers];
    let mut worker_queues: Vec<VecDeque<usize>> = vec![VecDeque::new(); n_workers];
    let mut driver_owner: usize = 0;
    let mut last_driver_poll_tick: u64 = 0;
    let mut next_rr_worker: usize = 0;

    let mut logical_cpu_work_ticks: u64 = 0;
    let mut logical_observer_ticks: u64 = 0;
    let mut peak_queue_depth: usize = 0;
    let mut peak_in_flight: usize = 0;
    let mut end_tick: u64 = workload.horizon_ticks;

    let lifo_enabled = treatment.lifo_slot_enabled();
    let eager_handoff = treatment.eager_driver_handoff();

    for tick in 0..=workload.horizon_ticks {
        // 1. Handle cancellations at current tick
        for (idx, task) in tasks.iter_mut().enumerate() {
            if matches!(task.state, TaskExecState::Done(_)) {
                continue;
            }
            if task.req.cancelled_at_tick == Some(tick) {
                if let TaskExecState::Running(w) = task.state {
                    worker_running[w] = None;
                }
                for w in 0..n_workers {
                    if worker_lifo[w] == Some(idx) {
                        worker_lifo[w] = None;
                    }
                    worker_queues[w].retain(|&x| x != idx);
                }
                task.state = TaskExecState::Done(RequestOutcome::Cancelled);
            }
        }

        // 2. Process arrived requests up to max_in_flight admission bound
        let mut active_in_flight = tasks
            .iter()
            .filter(|t| {
                matches!(
                    t.state,
                    TaskExecState::WaitingDriver
                        | TaskExecState::Queued
                        | TaskExecState::Running(_)
                )
            })
            .count();
        for (idx, task) in tasks.iter_mut().enumerate() {
            if task.state == TaskExecState::NotArrived
                && task.req.arrival_tick <= tick
                && active_in_flight < workload.max_in_flight
            {
                active_in_flight += 1;
                if task.req.kind.needs_driver_wakeup() {
                    task.state = TaskExecState::WaitingDriver;
                } else {
                    task.woken_tick = Some(tick);
                    task.state = TaskExecState::Queued;
                    let w = if task.req.kind.prefers_lifo_chain() {
                        // Burst work clusters on the driver-owning worker first, mirroring
                        // local wakeups on the active worker.
                        driver_owner
                    } else {
                        let chosen = next_rr_worker % n_workers;
                        next_rr_worker = next_rr_worker.wrapping_add(1);
                        chosen
                    };
                    if lifo_enabled && task.req.kind.prefers_lifo_chain() {
                        if let Some(prev) = worker_lifo[w].replace(idx) {
                            worker_queues[w].push_back(prev);
                        }
                    } else {
                        worker_queues[w].push_back(idx);
                    }
                }
            }
        }

        // 3. Driver poll for timer & I/O readiness
        let has_ready_driver_events = tasks
            .iter()
            .any(|t| t.state == TaskExecState::WaitingDriver && t.req.target_wakeup_tick <= tick);

        let driver_owner_blocked = worker_running[driver_owner]
            .is_some_and(|idx| tasks[idx].req.kind == RequestKind::BlockingNegativeControl);
        let driver_owner_busy_chain = worker_running[driver_owner].is_some()
            || worker_lifo[driver_owner].is_some()
            || !worker_queues[driver_owner].is_empty();

        // Check if eager handoff can transfer driver to an idle/non-blocked worker
        let mut can_poll_driver = false;
        if has_ready_driver_events {
            if eager_handoff {
                // Transfer driver eagerly if owner is busy or blocked and another worker can poll
                if driver_owner_blocked || driver_owner_busy_chain {
                    if let Some(alt) = (0..n_workers).find(|&w| {
                        w != driver_owner
                            && worker_running[w].is_none_or(|idx| {
                                tasks[idx].req.kind != RequestKind::BlockingNegativeControl
                            })
                    }) {
                        driver_owner = alt;
                        can_poll_driver = true;
                    } else if !driver_owner_blocked {
                        can_poll_driver = true;
                    }
                } else {
                    can_poll_driver = true;
                }
            } else {
                // Non-eager handoff: driver only polls if owner is idle OR poll interval elapsed
                // without being blocked on a non-yielding task AND without LIFO slot hogging.
                let lifo_hogging = lifo_enabled && worker_lifo[driver_owner].is_some();
                let interval_elapsed = tick.saturating_sub(last_driver_poll_tick)
                    >= workload.non_eager_driver_poll_interval;
                if !driver_owner_blocked
                    && (!driver_owner_busy_chain || (interval_elapsed && !lifo_hogging))
                {
                    can_poll_driver = true;
                }
            }
        }

        if can_poll_driver {
            last_driver_poll_tick = tick;
            for idx in 0..tasks.len() {
                if tasks[idx].state == TaskExecState::WaitingDriver
                    && tasks[idx].req.target_wakeup_tick <= tick
                {
                    tasks[idx].woken_tick = Some(tick);
                    tasks[idx].state = TaskExecState::Queued;
                    // Place onto least-loaded non-blocked worker or driver_owner
                    let target_w = (0..n_workers)
                        .filter(|&w| {
                            worker_running[w].is_none_or(|r| {
                                tasks[r].req.kind != RequestKind::BlockingNegativeControl
                            })
                        })
                        .min_by_key(|&w| {
                            worker_queues[w].len() + usize::from(worker_lifo[w].is_some())
                        })
                        .unwrap_or(driver_owner);
                    worker_queues[target_w].push_back(idx);
                }
            }
        }

        // 4. Assign queued/LIFO tasks to idle workers (with work-stealing across workers)
        for w in 0..n_workers {
            if worker_running[w].is_none() {
                let next_task = if lifo_enabled {
                    worker_lifo[w]
                        .take()
                        .or_else(|| worker_queues[w].pop_front())
                } else {
                    worker_queues[w].pop_front()
                };
                let next_task = next_task.or_else(|| {
                    // Steal from another worker's FIFO queue
                    (0..n_workers).find_map(|other| {
                        if other != w {
                            worker_queues[other].pop_front()
                        } else {
                            None
                        }
                    })
                });
                if let Some(idx) = next_task {
                    worker_running[w] = Some(idx);
                    tasks[idx].state = TaskExecState::Running(w);
                    tasks[idx].polls_executed += 1;
                    if workload.observer_enabled && workload.observer_poll_cost_ticks > 0 {
                        tasks[idx].remaining_work = tasks[idx]
                            .remaining_work
                            .saturating_add(workload.observer_poll_cost_ticks);
                        tasks[idx].observer_overhead_ticks = tasks[idx]
                            .observer_overhead_ticks
                            .saturating_add(workload.observer_poll_cost_ticks);
                        logical_observer_ticks = logical_observer_ticks
                            .saturating_add(workload.observer_poll_cost_ticks);
                    }
                }
            }
        }

        // Track pressure metrics
        let queued_now: usize = (0..n_workers)
            .map(|w| worker_queues[w].len() + usize::from(worker_lifo[w].is_some()))
            .sum();
        let in_flight_now = tasks
            .iter()
            .filter(|t| {
                matches!(
                    t.state,
                    TaskExecState::WaitingDriver
                        | TaskExecState::Queued
                        | TaskExecState::Running(_)
                )
            })
            .count();
        peak_queue_depth = peak_queue_depth.max(queued_now);
        peak_in_flight = peak_in_flight.max(in_flight_now);

        // 5. Execute 1 logical tick on each busy worker
        if tick < workload.horizon_ticks {
            for w in 0..n_workers {
                if let Some(idx) = worker_running[w] {
                    logical_cpu_work_ticks += 1;
                    tasks[idx].remaining_work = tasks[idx].remaining_work.saturating_sub(1);
                    if tasks[idx].req.kind != RequestKind::BlockingNegativeControl {
                        tasks[idx].remaining_before_yield =
                            tasks[idx].remaining_before_yield.saturating_sub(1);
                    }

                    if tasks[idx].remaining_work == 0 {
                        let done_tick = tick + 1;
                        tasks[idx].completed_tick = Some(done_tick);
                        worker_running[w] = None;
                        let expected = tasks[idx].req.expected_oracle_digest();
                        let observed = if tasks[idx].req.inject_corrupt_output {
                            sha256_hex(format!("corrupt:{}", tasks[idx].req.id).as_bytes())
                        } else {
                            expected.clone()
                        };
                        let digest_matched = observed == expected;
                        tasks[idx].oracle_verified = digest_matched;
                        let outcome = if !digest_matched {
                            RequestOutcome::OracleMismatchError
                        } else if done_tick > tasks[idx].req.deadline_tick {
                            // Exceeded deadlines are ALWAYS classified as failures, never excluded!
                            RequestOutcome::DeadlineExceededFailed
                        } else {
                            RequestOutcome::AcceptedVerified
                        };
                        tasks[idx].state = TaskExecState::Done(outcome);
                    } else if tasks[idx].remaining_before_yield == 0 {
                        // Cooperative yield
                        let yield_every = tasks[idx].req.yield_every_ticks.max(1);
                        tasks[idx].remaining_before_yield = yield_every;
                        worker_running[w] = None;
                        tasks[idx].state = TaskExecState::Queued;
                        if lifo_enabled && tasks[idx].req.kind.prefers_lifo_chain() {
                            if let Some(prev) = worker_lifo[w].replace(idx) {
                                worker_queues[w].push_back(prev);
                            }
                        } else {
                            worker_queues[w].push_back(idx);
                        }
                    }
                }
            }
        }

        if tasks
            .iter()
            .all(|t| matches!(t.state, TaskExecState::Done(_)))
        {
            end_tick = tick + 1;
            break;
        }
    }

    // Finalize any unfinished tasks at horizon
    let mut accepted_verified = 0;
    let mut deadline_exceeded_failed = 0;
    let mut oracle_errors = 0;
    let mut cancelled = 0;
    let mut incomplete = 0;
    let mut backlog_remaining = 0;
    let mut timer_io_planned = 0;
    let mut timer_io_accepted = 0;
    let mut timer_io_deadline_failed = 0;
    let mut latencies = Vec::new();
    let mut overshoots = Vec::new();
    let mut records = Vec::with_capacity(tasks.len());

    for t in &tasks {
        let outcome = match t.state {
            TaskExecState::Done(o) => o,
            TaskExecState::NotArrived
            | TaskExecState::WaitingDriver
            | TaskExecState::Queued
            | TaskExecState::Running(_) => {
                backlog_remaining += 1;
                RequestOutcome::IncompleteAtHorizon
            }
        };
        match outcome {
            RequestOutcome::AcceptedVerified => accepted_verified += 1,
            RequestOutcome::DeadlineExceededFailed => deadline_exceeded_failed += 1,
            RequestOutcome::OracleMismatchError => oracle_errors += 1,
            RequestOutcome::Cancelled => cancelled += 1,
            RequestOutcome::IncompleteAtHorizon => incomplete += 1,
        }
        if t.req.kind.needs_driver_wakeup() {
            timer_io_planned += 1;
            match outcome {
                RequestOutcome::AcceptedVerified => timer_io_accepted += 1,
                RequestOutcome::DeadlineExceededFailed => timer_io_deadline_failed += 1,
                _ => {}
            }
        }
        let timer_overshoot = if t.req.kind.needs_driver_wakeup() {
            t.woken_tick
                .map(|w| w.saturating_sub(t.req.target_wakeup_tick))
        } else {
            None
        };
        if let Some(ov) = timer_overshoot {
            overshoots.push(ov);
        }
        let latency = t
            .completed_tick
            .map(|c| c.saturating_sub(t.req.arrival_tick));
        if let Some(lat) = latency {
            // Retain deadline-exceeded samples in latency distribution rather than dropping them!
            latencies.push(lat);
        }
        records.push(RequestRecord {
            id: t.req.id.clone(),
            kind: t.req.kind,
            arrival_tick: t.req.arrival_tick,
            target_wakeup_tick: t.req.target_wakeup_tick,
            woken_tick: t.woken_tick,
            completed_tick: t.completed_tick,
            deadline_tick: t.req.deadline_tick,
            timer_overshoot_ticks: timer_overshoot,
            latency_ticks: latency,
            polls_executed: t.polls_executed,
            observer_overhead_ticks: t.observer_overhead_ticks,
            oracle_verified: t.oracle_verified,
            outcome,
        });
    }

    Ok(SchedulerCellResult {
        workload_id: workload.workload_id.clone(),
        seed: workload.seed,
        worker_count: workload.worker_count,
        cpu_quota_cores: workload.cpu_quota_cores,
        max_in_flight: workload.max_in_flight,
        non_eager_driver_poll_interval: workload.non_eager_driver_poll_interval,
        treatment,
        availability: TreatmentAvailability::Available,
        observer_enabled: workload.observer_enabled,
        consumer_callbacks_preserved: workload.preserve_consumer_callbacks,
        planned: tasks.len(),
        accepted_verified,
        deadline_exceeded_failed,
        oracle_errors,
        cancelled,
        incomplete,
        backlog_remaining,
        timer_io_planned,
        timer_io_accepted,
        timer_io_deadline_failed,
        logical_cpu_work_ticks,
        logical_observer_ticks,
        peak_queue_depth,
        peak_in_flight,
        observation_end_tick: end_tick,
        latency_all_completed: LatencyDistribution::from_samples(latencies),
        timer_io_overshoot: LatencyDistribution::from_samples(overshoots),
        wall_clock_throughput_rps: EvidenceValue::Unsupported {
            reason: "logical tick simulation never reports wall-clock requests/second".into(),
        },
        wall_clock_cpu_pct: EvidenceValue::Unknown {
            reason: "live Linux/NixOS Tokio runtime CPU telemetry unavailable in contract harness"
                .into(),
        },
        records,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadDecision {
    Supported,
    Rejected,
    Inconclusive,
}

impl WorkloadDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Rejected => "rejected",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Evaluates whether a candidate treatment improves over baseline.
/// Enforces the strict no-drop-win guard: a faster run that drops accepted work
/// or introduces oracle/incomplete errors CANNOT win (returns `Rejected`).
pub fn decide_candidate_vs_baseline(
    baseline: &SchedulerCellResult,
    candidate: &SchedulerCellResult,
) -> (WorkloadDecision, String) {
    if !candidate.availability.is_available() {
        return (
            WorkloadDecision::Inconclusive,
            "candidate treatment unavailable on selected Tokio build".into(),
        );
    }
    if candidate.accepted_verified < baseline.accepted_verified
        || candidate.oracle_errors > baseline.oracle_errors
        || candidate.incomplete > baseline.incomplete
    {
        return (
            WorkloadDecision::Rejected,
            format!(
                "no-drop-win guard: candidate accepted {}/{} (oracle_err={}, incomplete={}) cannot beat baseline {}/{}",
                candidate.accepted_verified,
                candidate.planned,
                candidate.oracle_errors,
                candidate.incomplete,
                baseline.accepted_verified,
                baseline.planned
            ),
        );
    }

    let base_ov = baseline.timer_io_overshoot.max_ticks.unwrap_or(u64::MAX);
    let cand_ov = candidate.timer_io_overshoot.max_ticks.unwrap_or(u64::MAX);
    let base_p99 = baseline.latency_all_completed.p99_ticks.unwrap_or(u64::MAX);
    let cand_p99 = candidate
        .latency_all_completed
        .p99_ticks
        .unwrap_or(u64::MAX);

    if candidate.accepted_verified > baseline.accepted_verified
        || (cand_ov < base_ov && cand_p99 <= base_p99)
    {
        (
            WorkloadDecision::Supported,
            format!(
                "candidate improved timer/IO progress (accepted {} vs {}, max overshoot {} vs {} ticks, p99 {} vs {} ticks) with zero dropped work",
                candidate.accepted_verified,
                baseline.accepted_verified,
                cand_ov,
                base_ov,
                cand_p99,
                base_p99
            ),
        )
    } else if cand_ov > base_ov || cand_p99 > base_p99 {
        (
            WorkloadDecision::Rejected,
            format!(
                "candidate regressed tail metrics (overshoot {cand_ov} vs {base_ov}, p99 {cand_p99} vs {base_p99})"
            ),
        )
    } else {
        (
            WorkloadDecision::Inconclusive,
            "no measurable separation between candidate and baseline on this modeled workload"
                .into(),
        )
    }
}

pub fn build_contention_workload(seed: u64, observer_enabled: bool) -> SchedulerWorkload {
    let shift = seed % 3;
    let mut requests = Vec::new();
    // Ready bursts that hog LIFO slot and driver poll cadence
    for i in 0..8u64 {
        requests.push(ScheduledRequest {
            id: format!("burst-{seed}-{i}"),
            kind: RequestKind::CompetingReadyBurst,
            arrival_tick: shift + (i / 2),
            target_wakeup_tick: shift + (i / 2),
            work_quanta_ticks: 4,
            yield_every_ticks: 2,
            deadline_tick: 80,
            payload_seed: format!("b-{seed}-{i}"),
            cancelled_at_tick: None,
            inject_corrupt_output: false,
        });
    }
    // Timer-sensitive requests needing prompt driver wakeup and bounded FIFO progress
    for i in 0..4u64 {
        let fire = shift + 3 + i * 3;
        requests.push(ScheduledRequest {
            id: format!("timer-{seed}-{i}"),
            kind: RequestKind::TimerSensitive,
            arrival_tick: shift,
            target_wakeup_tick: fire,
            work_quanta_ticks: 2,
            yield_every_ticks: 2,
            deadline_tick: fire + 12,
            payload_seed: format!("t-{seed}-{i}"),
            cancelled_at_tick: None,
            inject_corrupt_output: false,
        });
    }
    // I/O readiness requests
    for i in 0..4u64 {
        let ready = shift + 4 + i * 3;
        requests.push(ScheduledRequest {
            id: format!("io-{seed}-{i}"),
            kind: RequestKind::IoReadiness,
            arrival_tick: shift + 1,
            target_wakeup_tick: ready,
            work_quanta_ticks: 2,
            yield_every_ticks: 2,
            deadline_tick: ready + 13,
            payload_seed: format!("io-{seed}-{i}"),
            cancelled_at_tick: None,
            inject_corrupt_output: false,
        });
    }
    // Cooperative CPU-contention tasks with explicit yields
    for i in 0..3u64 {
        requests.push(ScheduledRequest {
            id: format!("coop-cpu-{seed}-{i}"),
            kind: RequestKind::CooperativeCpuQuantum,
            arrival_tick: shift + 1 + i,
            target_wakeup_tick: shift + 1 + i,
            work_quanta_ticks: 6,
            yield_every_ticks: 2,
            deadline_tick: 90,
            payload_seed: format!("c-{seed}-{i}"),
            cancelled_at_tick: None,
            inject_corrupt_output: false,
        });
    }
    SchedulerWorkload {
        workload_id: format!("matched-timer-io-contention-seed{seed}"),
        seed,
        worker_count: 2,
        cpu_quota_cores: 2,
        max_in_flight: 32,
        horizon_ticks: 120,
        non_eager_driver_poll_interval: 8,
        observer_enabled,
        observer_poll_cost_ticks: 1,
        preserve_consumer_callbacks: true,
        requests,
    }
}

pub fn build_blocking_negative_control_workload() -> SchedulerWorkload {
    let mut requests = Vec::new();
    // Both workers saturated by intentionally non-yielding blocking tasks
    for i in 0..2u64 {
        requests.push(ScheduledRequest {
            id: format!("blocking-neg-{i}"),
            kind: RequestKind::BlockingNegativeControl,
            arrival_tick: 0,
            target_wakeup_tick: 0,
            work_quanta_ticks: 40,
            yield_every_ticks: 40,
            deadline_tick: 50,
            payload_seed: format!("blk-{i}"),
            cancelled_at_tick: None,
            inject_corrupt_output: false,
        });
    }
    // Timer request with tight deadline that NO scheduler setting can rescue while all workers block
    requests.push(ScheduledRequest {
        id: "timer-starved-by-blocking".into(),
        kind: RequestKind::TimerSensitive,
        arrival_tick: 0,
        target_wakeup_tick: 2,
        work_quanta_ticks: 2,
        yield_every_ticks: 2,
        deadline_tick: 12,
        payload_seed: "starved".into(),
        cancelled_at_tick: None,
        inject_corrupt_output: false,
    });
    SchedulerWorkload {
        workload_id: "blocking-non-yielding-negative-control".into(),
        seed: 99,
        worker_count: 2,
        cpu_quota_cores: 2,
        max_in_flight: 8,
        horizon_ticks: 80,
        non_eager_driver_poll_interval: 8,
        observer_enabled: false,
        observer_poll_cost_ticks: 0,
        preserve_consumer_callbacks: true,
        requests,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepeatedSeedSpread {
    pub treatment: SchedulerTreatment,
    pub seeds_run: Vec<u64>,
    pub accepted_min: usize,
    pub accepted_max: usize,
    pub max_overshoot_min: Option<u64>,
    pub max_overshoot_max: Option<u64>,
    pub p99_latency_min: Option<u64>,
    pub p99_latency_max: Option<u64>,
}

impl RepeatedSeedSpread {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("treatment", JsonValue::str(self.treatment.as_str())),
            (
                "seeds_run",
                JsonValue::Array(
                    self.seeds_run
                        .iter()
                        .copied()
                        .map(JsonValue::UInt)
                        .collect(),
                ),
            ),
            ("accepted_min", JsonValue::UInt(self.accepted_min as u64)),
            ("accepted_max", JsonValue::UInt(self.accepted_max as u64)),
            (
                "max_overshoot_min",
                JsonValue::opt_u64(self.max_overshoot_min),
            ),
            (
                "max_overshoot_max",
                JsonValue::opt_u64(self.max_overshoot_max),
            ),
            ("p99_latency_min", JsonValue::opt_u64(self.p99_latency_min)),
            ("p99_latency_max", JsonValue::opt_u64(self.p99_latency_max)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokioSchedulingSuiteReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_runtime_status: EvidenceClass,
    pub pinned_reference_repo: String,
    pub pinned_reference_rev: String,
    pub pinned_reference_license: String,
    pub wrapper_imported: bool,
    pub cells_observer_off: Vec<SchedulerCellResult>,
    pub cells_observer_on: Vec<SchedulerCellResult>,
    pub repeated_seed_spreads: Vec<RepeatedSeedSpread>,
    pub blocking_negative_control: Vec<SchedulerCellResult>,
    pub unavailable_without_tokio_unstable: Vec<(SchedulerTreatment, TreatmentAvailability)>,
    pub no_drop_win_guard_verified: bool,
    pub modeled_decision: WorkloadDecision,
    pub modeled_decision_reason: String,
    pub live_physical_decision: WorkloadDecision,
    pub live_physical_decision_reason: String,
}

impl TokioSchedulingSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            ("evidence_class", JsonValue::str(self.evidence_class.as_str())),
            (
                "external_runtime_status",
                JsonValue::str(self.external_runtime_status.as_str()),
            ),
            (
                "linked_issues",
                JsonValue::Array(vec![
                    JsonValue::str("systems-lab#4"),
                    JsonValue::str("systems-lab#7"),
                    JsonValue::str("systems-lab#19"),
                    JsonValue::str("systems-lab#22"),
                ]),
            ),
            (
                "pinned_reference",
                JsonValue::object([
                    ("repo", JsonValue::str(&self.pinned_reference_repo)),
                    ("revision", JsonValue::str(&self.pinned_reference_rev)),
                    ("license", JsonValue::str(&self.pinned_reference_license)),
                    ("wrapper_imported", JsonValue::Bool(self.wrapper_imported)),
                    (
                        "note",
                        JsonValue::str(
                            "Explicit experiment settings preferred over importing oxide-tokio-rt; consumer callbacks preserved; Aspen/Kiln/Lattice defaults remain consumer decisions.",
                        ),
                    ),
                ]),
            ),
            (
                "runtime_identities",
                JsonValue::object([
                    ("package_version", JsonValue::str(env!("CARGO_PKG_VERSION"))),
                    ("rust_msrv", JsonValue::str("1.85")),
                    (
                        "tokio_crate_version",
                        JsonValue::str("unavailable_external_runtime (dependency-free pure core)"),
                    ),
                    (
                        "nix_host_hardware",
                        JsonValue::str("unknown (contract harness only; live Linux/NixOS measurement unexecuted)"),
                    ),
                    (
                        "command",
                        JsonValue::str("systems-lab tokio-scheduling --out <NEW_DIR>"),
                    ),
                ]),
            ),
            (
                "cells_observer_off",
                JsonValue::Array(
                    self.cells_observer_off
                        .iter()
                        .map(SchedulerCellResult::to_json)
                        .collect(),
                ),
            ),
            (
                "cells_observer_on",
                JsonValue::Array(
                    self.cells_observer_on
                        .iter()
                        .map(SchedulerCellResult::to_json)
                        .collect(),
                ),
            ),
            (
                "repeated_seed_spreads",
                JsonValue::Array(
                    self.repeated_seed_spreads
                        .iter()
                        .map(RepeatedSeedSpread::to_json)
                        .collect(),
                ),
            ),
            (
                "blocking_negative_control",
                JsonValue::Array(
                    self.blocking_negative_control
                        .iter()
                        .map(SchedulerCellResult::to_json)
                        .collect(),
                ),
            ),
            (
                "unavailable_without_tokio_unstable",
                JsonValue::Array(
                    self.unavailable_without_tokio_unstable
                        .iter()
                        .map(|(t, a)| {
                            JsonValue::object([
                                ("treatment", JsonValue::str(t.as_str())),
                                ("availability", a.to_json()),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "no_drop_win_guard_verified",
                JsonValue::Bool(self.no_drop_win_guard_verified),
            ),
            (
                "modeled_decision",
                JsonValue::object([
                    ("verdict", JsonValue::str(self.modeled_decision.as_str())),
                    ("reason", JsonValue::str(&self.modeled_decision_reason)),
                ]),
            ),
            (
                "live_physical_decision",
                JsonValue::object([
                    (
                        "verdict",
                        JsonValue::str(self.live_physical_decision.as_str()),
                    ),
                    (
                        "reason",
                        JsonValue::str(&self.live_physical_decision_reason),
                    ),
                ]),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        writeln!(
            md,
            "# Issue #22: Tokio LIFO Slot & Eager Driver Handoff Comparison\n\n\
             - **Evidence class**: `{}` (external Linux/NixOS Tokio runtime: `{}`)\n\
             - **Reference**: `{}` @ `{}` (`{}`; wrapper imported: `{}`)\n\
             - **Modeled workload decision**: `{}` — {}\n\
             - **Live physical decision**: `{}` — {}\n\n\
             ## Primary Matched Contention Cohort (Seed 1, Observer Off vs On)\n\n\
             | Treatment | Observer | Accepted/Planned | Deadline Failed | Max Timer/IO Overshoot (ticks) | p99 Latency (ticks) | Observer Cost (ticks) |\n\
             | --- | --- | --- | --- | --- | --- | --- |",
            self.evidence_class.as_str(),
            self.external_runtime_status.as_str(),
            self.pinned_reference_repo,
            self.pinned_reference_rev,
            self.pinned_reference_license,
            self.wrapper_imported,
            self.modeled_decision.as_str(),
            self.modeled_decision_reason,
            self.live_physical_decision.as_str(),
            self.live_physical_decision_reason,
        )
        .expect("md write");
        for cell in self
            .cells_observer_off
            .iter()
            .chain(self.cells_observer_on.iter())
        {
            writeln!(
                md,
                "| `{}` | {} | {}/{} | {} | {} | {} | {} |",
                cell.treatment.as_str(),
                if cell.observer_enabled { "on" } else { "off" },
                cell.accepted_verified,
                cell.planned,
                cell.deadline_exceeded_failed,
                cell.timer_io_overshoot
                    .max_ticks
                    .map_or_else(|| "n/a".into(), |v| v.to_string()),
                cell.latency_all_completed
                    .p99_ticks
                    .map_or_else(|| "n/a".into(), |v| v.to_string()),
                cell.logical_observer_ticks,
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Repeated-Seed Variance (Seeds 1, 2, 3; Observer Off)\n\n\
             | Treatment | Accepted Range | Max Overshoot Range (ticks) | p99 Latency Range (ticks) |\n\
             | --- | --- | --- | --- |"
        )
        .expect("md write");
        for s in &self.repeated_seed_spreads {
            let fmt_opt = |v: Option<u64>| v.map_or_else(|| "unknown".into(), |n| n.to_string());
            writeln!(
                md,
                "| `{}` | {}..={} | {}..={} | {}..={} |",
                s.treatment.as_str(),
                s.accepted_min,
                s.accepted_max,
                fmt_opt(s.max_overshoot_min),
                fmt_opt(s.max_overshoot_max),
                fmt_opt(s.p99_latency_min),
                fmt_opt(s.p99_latency_max),
            )
            .expect("md write");
        }
        let blocking_summary = self
            .blocking_negative_control
            .iter()
            .map(|c| {
                format!(
                    "`{}`: {}/{} timer/IO deadline failed",
                    c.treatment.as_str(),
                    c.timer_io_deadline_failed,
                    c.timer_io_planned
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        writeln!(
            md,
            "\n## Blocking Non-Yielding Negative Control\n\n\
             No scheduler setting rescues unbounded non-yielding blocking tasks: {blocking_summary}.\n\n\
             ## Guardrails & Limitations\n\n\
             - Exceeded deadlines remain in raw rows and distributions as failures, never dropped.\n\
             - No-drop-win guard verified: `{}` (a faster cell with corrupted/dropped work is rejected).\n\
             - Missing `tokio_unstable` marks candidate treatments `unavailable` rather than mutating the baseline.\n\
             - No production default change in Aspen, Kiln, or Lattice is mandated by this contract harness.",
            self.no_drop_win_guard_verified
        )
        .expect("md write");
        md
    }
}

pub fn run_tokio_scheduling_suite() -> Result<TokioSchedulingSuiteReport, String> {
    let seed1_off = build_contention_workload(1, false);
    let seed1_on = build_contention_workload(1, true);

    let mut cells_observer_off = Vec::new();
    let mut cells_observer_on = Vec::new();
    for t in SchedulerTreatment::all() {
        cells_observer_off.push(simulate_tokio_scheduler(&seed1_off, t)?);
        cells_observer_on.push(simulate_tokio_scheduler(&seed1_on, t)?);
    }

    // Repeated matched seeds (1, 2, 3) for variance spread
    let seeds = [1u64, 2, 3];
    let mut repeated_seed_spreads = Vec::new();
    for t in SchedulerTreatment::all() {
        let mut acc_min = usize::MAX;
        let mut acc_max = 0usize;
        let mut ov_min: Option<u64> = None;
        let mut ov_max: Option<u64> = None;
        let mut p99_min: Option<u64> = None;
        let mut p99_max: Option<u64> = None;
        for &seed in &seeds {
            let w = build_contention_workload(seed, false);
            let res = simulate_tokio_scheduler(&w, t)?;
            acc_min = acc_min.min(res.accepted_verified);
            acc_max = acc_max.max(res.accepted_verified);
            if let Some(ov) = res.timer_io_overshoot.max_ticks {
                ov_min = Some(ov_min.map_or(ov, |cur| cur.min(ov)));
                ov_max = Some(ov_max.map_or(ov, |cur| cur.max(ov)));
            }
            if let Some(p99) = res.latency_all_completed.p99_ticks {
                p99_min = Some(p99_min.map_or(p99, |cur| cur.min(p99)));
                p99_max = Some(p99_max.map_or(p99, |cur| cur.max(p99)));
            }
        }
        repeated_seed_spreads.push(RepeatedSeedSpread {
            treatment: t,
            seeds_run: seeds.to_vec(),
            accepted_min: acc_min,
            accepted_max: acc_max,
            max_overshoot_min: ov_min,
            max_overshoot_max: ov_max,
            p99_latency_min: p99_min,
            p99_latency_max: p99_max,
        });
    }

    // Blocking negative control across all 4 treatments
    let blocking_w = build_blocking_negative_control_workload();
    let mut blocking_negative_control = Vec::new();
    for t in SchedulerTreatment::all() {
        blocking_negative_control.push(simulate_tokio_scheduler(&blocking_w, t)?);
    }

    // Unavailable treatment check when tokio_unstable is disabled
    let unavailable_without_tokio_unstable = SchedulerTreatment::all()
        .into_iter()
        .map(|t| (t, evaluate_treatment_availability(t, false, false, false)))
        .collect();

    // Verify no-drop-win guard using a synthetic corrupted faster candidate
    let mut corrupt_w = build_contention_workload(1, false);
    corrupt_w.requests[0].inject_corrupt_output = true;
    let corrupt_candidate =
        simulate_tokio_scheduler(&corrupt_w, SchedulerTreatment::CombinedTreatment)?;
    let (guard_verdict, _) =
        decide_candidate_vs_baseline(&cells_observer_off[0], &corrupt_candidate);
    let no_drop_win_guard_verified = guard_verdict == WorkloadDecision::Rejected;

    let (modeled_decision, modeled_decision_reason) =
        decide_candidate_vs_baseline(&cells_observer_off[0], &cells_observer_off[3]);

    Ok(TokioSchedulingSuiteReport {
        schema: TOKIO_SCHEDULING_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::SyntheticTicks,
        external_runtime_status: EvidenceClass::UnavailableExternalRuntime,
        pinned_reference_repo: "oxidecomputer/oxide-tokio-rt".into(),
        pinned_reference_rev: OXIDE_TOKIO_RT_REV.into(),
        pinned_reference_license: OXIDE_TOKIO_RT_LICENSE.into(),
        wrapper_imported: false,
        cells_observer_off,
        cells_observer_on,
        repeated_seed_spreads,
        blocking_negative_control,
        unavailable_without_tokio_unstable,
        no_drop_win_guard_verified,
        modeled_decision,
        modeled_decision_reason,
        live_physical_decision: WorkloadDecision::Inconclusive,
        live_physical_decision_reason:
            "live Linux/NixOS Tokio multi-thread wall-clock execution is unavailable in this pure contract harness".into(),
    })
}
