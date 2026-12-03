//! Pure deterministic queueing experiment. No clocks, I/O, processes or models.

use std::collections::{BTreeSet, VecDeque};

pub mod artifact_readiness;
pub mod causal_backpressure;
pub mod cgroup_isolation;
pub mod checkpoint_custody;
pub mod checkpoint_custody_shell;
pub mod composition;
pub mod distributed_serving;
pub mod durable_benchmark;
pub mod ebpf_bundles;
pub mod evidence;
pub mod fairness;
pub mod fixture;
pub mod hubris_supervision;
pub mod json;
pub mod latent_wire_custody;
pub mod lifecycle_accounting;
pub mod live_assertions;
pub mod macos_vmm_parity;
pub mod native_tools;
pub mod postmortem_tokio;
pub mod probe_overhead;
pub mod protected_eval;
pub mod recovery;
pub mod renews_sqlite_gc;
pub mod rivet_worker_loss;
pub mod rlm_offloading;
pub mod saga_recovery;
pub mod serving_fixture;
pub mod sha256;
pub mod slime_nntp_catchup;
pub mod storage;
pub mod task_allocation;
pub mod throughput;
pub mod tokio_scheduling;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub campaign: String,
    pub arrival_tick: u64,
    pub service_ticks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    pub id: String,
    pub worker_slots: usize,
    pub service_slots: usize,
    pub queue_capacity: usize,
    pub retry_delay_ticks: u64,
    pub max_attempts: u32,
    pub horizon_ticks: u64,
    pub tasks: Vec<Task>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    FixedFifo,
    CapacityFifo,
    CapacityRoundRobin,
}

impl Policy {
    pub fn name(self) -> &'static str {
        match self {
            Self::FixedFifo => "fixed-fifo",
            Self::CapacityFifo => "capacity-fifo",
            Self::CapacityRoundRobin => "capacity-round-robin",
        }
    }

    pub fn all() -> [Self; 3] {
        [
            Self::FixedFifo,
            Self::CapacityFifo,
            Self::CapacityRoundRobin,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Queued,
    Running,
    Completed,
    RetryExhausted,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pending => "unfinished-pending",
            Self::Queued => "unfinished-queued",
            Self::Running => "unfinished-running",
            Self::Completed => "completed",
            Self::RetryExhausted => "failed-retry-exhausted",
        }
    }

    fn terminal(self) -> bool {
        matches!(self, Self::Completed | Self::RetryExhausted)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskResult {
    pub task: Task,
    pub status: Status,
    pub attempts: u32,
    pub rejections: u32,
    pub admitted_tick: Option<u64>,
    pub started_tick: Option<u64>,
    pub completed_tick: Option<u64>,
}

impl TaskResult {
    pub fn admission_wait(&self) -> Option<u64> {
        self.admitted_tick.map(|t| t - self.task.arrival_tick)
    }

    pub fn service_queue_wait(&self) -> Option<u64> {
        self.started_tick
            .zip(self.admitted_tick)
            .map(|(s, a)| s - a)
    }

    pub fn latency(&self) -> Option<u64> {
        self.completed_tick.map(|t| t - self.task.arrival_tick)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Population {
    pub planned: usize,
    pub completed: usize,
    pub failed: usize,
    pub unfinished: usize,
    pub unfinished_pending: usize,
    pub unfinished_queued: usize,
    pub unfinished_running: usize,
    pub attempts: u64,
    pub rejections: u64,
    pub admitted: usize,
    pub admission_wait_sum_ticks: u64,
    pub started: usize,
    pub queue_wait_sum_ticks: u64,
    pub latency_sum_ticks: u64,
    pub first_completion_tick: Option<u64>,
    pub last_completion_tick: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignResult {
    pub campaign: String,
    pub population: Population,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmResult {
    pub policy: Policy,
    pub observation_end_tick: u64,
    /// Defined only when every planned task completed, from origin tick zero.
    pub makespan_ticks: Option<u64>,
    pub peak_occupied_workers: usize,
    pub peak_in_service: usize,
    pub peak_queued: usize,
    pub population: Population,
    pub campaigns: Vec<CampaignResult>,
    pub tasks: Vec<TaskResult>,
}

fn nonempty_bounded(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128
}

/// Validate every input before simulation; accepted tasks always need service.
pub fn validate(scenario: &Scenario) -> Result<(), String> {
    if !nonempty_bounded(&scenario.id) || scenario.tasks.is_empty() || scenario.tasks.len() > 256 {
        return Err("scenario needs a bounded ID and 1..=256 tasks".into());
    }
    if scenario.worker_slots == 0
        || scenario.worker_slots > 64
        || scenario.service_slots == 0
        || scenario.service_slots > 64
        || scenario.queue_capacity > 64
    {
        return Err("worker/service slots must be 1..=64; queue capacity 0..=64".into());
    }
    if scenario.horizon_ticks == 0
        || scenario.horizon_ticks > 100_000
        || scenario.retry_delay_ticks == 0
        || scenario.retry_delay_ticks > 100_000
        || scenario.max_attempts == 0
        || scenario.max_attempts > 1000
    {
        return Err("horizon/retry delay must be 1..=100000; attempts 1..=1000".into());
    }
    let mut ids = BTreeSet::new();
    for task in &scenario.tasks {
        if !nonempty_bounded(&task.id) || !nonempty_bounded(&task.campaign) || !ids.insert(&task.id)
        {
            return Err("task/campaign IDs must be nonempty and bounded; task IDs unique".into());
        }
        if task.arrival_tick > scenario.horizon_ticks
            || task.service_ticks == 0
            || task.service_ticks > 100_000
        {
            return Err("arrival must be within horizon; service duration 1..=100000".into());
        }
    }
    Ok(())
}

fn summarize<'a>(tasks: impl Iterator<Item = &'a TaskResult>) -> Population {
    let mut summary = Population::default();
    for result in tasks {
        summary.planned += 1;
        summary.attempts += u64::from(result.attempts);
        summary.rejections += u64::from(result.rejections);
        match result.status {
            Status::Completed => summary.completed += 1,
            Status::RetryExhausted => summary.failed += 1,
            Status::Pending => summary.unfinished_pending += 1,
            Status::Queued => summary.unfinished_queued += 1,
            Status::Running => summary.unfinished_running += 1,
        }
        summary.unfinished =
            summary.unfinished_pending + summary.unfinished_queued + summary.unfinished_running;
        if let Some(wait) = result.admission_wait() {
            summary.admitted += 1;
            summary.admission_wait_sum_ticks += wait;
        }
        if let Some(wait) = result.service_queue_wait() {
            summary.started += 1;
            summary.queue_wait_sum_ticks += wait;
        }
        if let Some(latency) = result.latency() {
            summary.latency_sum_ticks += latency;
        }
        if let Some(tick) = result.completed_tick {
            summary.first_completion_tick = Some(
                summary
                    .first_completion_tick
                    .map_or(tick, |old| old.min(tick)),
            );
            summary.last_completion_tick = Some(
                summary
                    .last_completion_tick
                    .map_or(tick, |old| old.max(tick)),
            );
        }
    }
    summary
}

/// Compare all reference policies on the same immutable scenario.
pub fn compare(scenario: &Scenario) -> Result<Vec<ArmResult>, String> {
    validate(scenario)?;
    Policy::all()
        .into_iter()
        .map(|policy| simulate(scenario, policy))
        .collect()
}

/// At each boundary: complete service, stop at horizon, promote the FIFO queue,
/// then admit eligible work. Capacity-aware policies see exact current capacity
/// inside this model, not a sampled or stale remote observation.
pub fn simulate(scenario: &Scenario, policy: Policy) -> Result<ArmResult, String> {
    validate(scenario)?;
    let mut tasks: Vec<_> = scenario
        .tasks
        .iter()
        .cloned()
        .map(|task| TaskResult {
            task,
            status: Status::Pending,
            attempts: 0,
            rejections: 0,
            admitted_tick: None,
            started_tick: None,
            completed_tick: None,
        })
        .collect();
    let mut eligible_at = vec![0; tasks.len()];
    let mut finish_at = vec![None; tasks.len()];
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut running: BTreeSet<usize> = BTreeSet::new();
    let campaigns: Vec<_> = tasks
        .iter()
        .map(|t| t.task.campaign.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut next_campaign = 0;
    let mut peak_occupied_workers = 0;
    let mut peak_in_service = 0;
    let mut peak_queued = 0;
    let mut end_tick = scenario.horizon_ticks;
    for tick in 0..=scenario.horizon_ticks {
        let finished: Vec<_> = running
            .iter()
            .copied()
            .filter(|&i| finish_at[i] == Some(tick))
            .collect();
        for index in finished {
            running.remove(&index);
            tasks[index].status = Status::Completed;
            tasks[index].completed_tick = Some(tick);
        }
        if tasks.iter().all(|task| task.status.terminal()) {
            end_tick = tick;
            break;
        }
        if tick == scenario.horizon_ticks {
            break;
        }
        while running.len() < scenario.service_slots {
            let Some(index) = queue.pop_front() else {
                break;
            };
            tasks[index].status = Status::Running;
            tasks[index].started_tick = Some(tick);
            finish_at[index] = Some(tick + tasks[index].task.service_ticks);
            running.insert(index);
        }
        while running.len() + queue.len() < scenario.worker_slots {
            if policy != Policy::FixedFifo
                && running.len() + queue.len() >= scenario.service_slots + scenario.queue_capacity
            {
                break;
            }
            let ready = |index: usize| {
                tasks[index].status == Status::Pending
                    && tasks[index].task.arrival_tick <= tick
                    && eligible_at[index] <= tick
            };
            let fifo = |campaign: Option<&str>| {
                (0..tasks.len())
                    .filter(|&i| {
                        ready(i) && campaign.is_none_or(|name| tasks[i].task.campaign == name)
                    })
                    .min_by_key(|&i| (tasks[i].task.arrival_tick, i))
            };
            let choice = if policy == Policy::CapacityRoundRobin {
                (0..campaigns.len()).find_map(|offset| {
                    let campaign_index = (next_campaign + offset) % campaigns.len();
                    fifo(Some(&campaigns[campaign_index])).map(|task| (task, Some(campaign_index)))
                })
            } else {
                fifo(None).map(|task| (task, None))
            };
            let Some((index, campaign_index)) = choice else {
                break;
            };
            tasks[index].attempts += 1;
            if running.len() < scenario.service_slots {
                tasks[index].status = Status::Running;
                tasks[index].admitted_tick = Some(tick);
                tasks[index].started_tick = Some(tick);
                finish_at[index] = Some(tick + tasks[index].task.service_ticks);
                running.insert(index);
            } else if queue.len() < scenario.queue_capacity {
                tasks[index].status = Status::Queued;
                tasks[index].admitted_tick = Some(tick);
                queue.push_back(index);
            } else {
                tasks[index].rejections += 1;
                if tasks[index].attempts == scenario.max_attempts {
                    tasks[index].status = Status::RetryExhausted;
                } else {
                    eligible_at[index] = tick + scenario.retry_delay_ticks;
                }
            }
            if let Some(campaign_index) = campaign_index {
                next_campaign = (campaign_index + 1) % campaigns.len();
            }
            peak_occupied_workers = peak_occupied_workers.max(running.len() + queue.len());
            peak_in_service = peak_in_service.max(running.len());
            peak_queued = peak_queued.max(queue.len());
        }
    }
    let population = summarize(tasks.iter());
    let makespan_ticks = (population.completed == population.planned).then_some(end_tick);
    let campaigns = campaigns
        .into_iter()
        .map(|campaign| CampaignResult {
            population: summarize(tasks.iter().filter(|task| task.task.campaign == campaign)),
            campaign,
        })
        .collect();
    Ok(ArmResult {
        policy,
        observation_end_tick: end_tick,
        makespan_ticks,
        peak_occupied_workers,
        peak_in_service,
        peak_queued,
        population,
        campaigns,
        tasks,
    })
}
