use std::collections::BTreeSet;

use systems_lab::{compare, fixture, simulate, validate, ArmResult, Policy, Scenario, Status};

// Reconstruct occupied intervals from emitted task rows rather than trusting
// the simulator's peak counters. Boundaries use [admitted, completed).
fn check_conservation(scenario: &Scenario, arm: &ArmResult) {
    let p = &arm.population;
    assert_eq!(p.planned, scenario.tasks.len());
    assert_eq!(p.planned, p.completed + p.failed + p.unfinished);
    assert_eq!(
        p.unfinished,
        p.unfinished_pending + p.unfinished_queued + p.unfinished_running
    );
    assert_eq!(arm.tasks.len(), scenario.tasks.len());
    assert_eq!(
        arm.tasks
            .iter()
            .map(|r| &r.task.id)
            .collect::<BTreeSet<_>>()
            .len(),
        p.planned
    );
    for (result, expected) in arm.tasks.iter().zip(&scenario.tasks) {
        assert_eq!(&result.task, expected);
        assert_eq!(
            result.attempts,
            result.rejections + u32::from(result.admitted_tick.is_some())
        );
        assert!(result.attempts <= scenario.max_attempts);
        if let Some(admitted) = result.admitted_tick {
            assert!(admitted >= result.task.arrival_tick);
            assert!(admitted < scenario.horizon_ticks);
        }
        if let Some(started) = result.started_tick {
            assert!(started >= result.admitted_tick.unwrap());
        }
        if let Some(completed) = result.completed_tick {
            assert_eq!(
                completed - result.started_tick.unwrap(),
                result.task.service_ticks
            );
            assert!(completed <= scenario.horizon_ticks);
            assert_eq!(result.status, Status::Completed);
        }
        if result.status == Status::RetryExhausted {
            assert_eq!(result.attempts, scenario.max_attempts);
            assert_eq!(result.rejections, result.attempts);
            assert!(result.completed_tick.is_none());
        }
    }
    let mut peak_worker = 0;
    let mut peak_service = 0;
    let mut peak_queue = 0;
    for tick in 0..=arm.observation_end_tick {
        let active = |r: &&systems_lab::TaskResult| r.completed_tick.is_none_or(|end| tick < end);
        let occupied = arm
            .tasks
            .iter()
            .filter(active)
            .filter(|r| r.admitted_tick.is_some_and(|start| start <= tick))
            .count();
        let in_service = arm
            .tasks
            .iter()
            .filter(active)
            .filter(|r| r.started_tick.is_some_and(|start| start <= tick))
            .count();
        let queued = occupied - in_service;
        assert!(occupied <= scenario.worker_slots);
        assert!(in_service <= scenario.service_slots);
        assert!(queued <= scenario.queue_capacity);
        peak_worker = peak_worker.max(occupied);
        peak_service = peak_service.max(in_service);
        peak_queue = peak_queue.max(queued);
    }
    assert_eq!(arm.peak_occupied_workers, peak_worker);
    assert_eq!(arm.peak_in_service, peak_service);
    assert_eq!(arm.peak_queued, peak_queue);
}

#[test]
fn baseline_preserves_work_and_exposes_attempt_and_campaign_wait_controls() {
    let scenario = fixture::shared_serving();
    let results = compare(&scenario).unwrap();
    for result in &results {
        check_conservation(&scenario, result);
        assert_eq!(result.population.completed, 12);
        assert_eq!(result.makespan_ticks, Some(36));
        assert_eq!(result.peak_occupied_workers, 2);
        assert_eq!(result.population.latency_sum_ticks, 234);
    }
    assert_eq!(
        (
            results[0].population.attempts,
            results[0].population.rejections
        ),
        (177, 165)
    );
    for result in &results[1..] {
        assert_eq!(
            (result.population.attempts, result.population.rejections),
            (12, 0)
        );
    }
    // Same final shares hide an important ordering difference. This is a
    // task-count admission observation, not a general fairness guarantee.
    let fifo_b = &results[1].campaigns[1].population;
    let rr_b = &results[2].campaigns[1].population;
    assert_eq!(fifo_b.first_completion_tick, Some(21));
    assert_eq!(rr_b.first_completion_tick, Some(6));
    assert_eq!(
        (fifo_b.latency_sum_ticks, rr_b.latency_sum_ticks),
        (171, 126)
    );
    assert_eq!((fifo_b.completed, rr_b.completed), (6, 6));
}

#[test]
fn retry_exhaustion_is_failure_and_never_completion() {
    let mut scenario = fixture::shared_serving();
    scenario.max_attempts = 1;
    let results = compare(&scenario).unwrap();
    for result in &results {
        check_conservation(&scenario, result);
    }
    let fixed = &results[0];
    assert_eq!(
        (
            fixed.population.completed,
            fixed.population.failed,
            fixed.population.unfinished
        ),
        (2, 10, 0)
    );
    assert_eq!(fixed.makespan_ticks, None);
    assert_eq!(fixed.observation_end_tick, 6);
    assert_eq!(results[1].population.completed, 12);
}

#[test]
fn horizon_retains_each_unfinished_phase_and_counts_exact_boundary_completion() {
    let mut scenario = fixture::shared_serving();
    scenario.horizon_ticks = 2;
    for result in compare(&scenario).unwrap() {
        check_conservation(&scenario, &result);
        let p = &result.population;
        assert_eq!(
            (
                p.completed,
                p.unfinished_pending,
                p.unfinished_queued,
                p.unfinished_running
            ),
            (0, 10, 1, 1)
        );
        assert_eq!(result.makespan_ticks, None);
    }
    scenario.horizon_ticks = 3;
    let result = simulate(&scenario, Policy::CapacityFifo).unwrap();
    check_conservation(&scenario, &result);
    let p = result.population;
    assert_eq!(
        (
            p.completed,
            p.unfinished_pending,
            p.unfinished_queued,
            p.unfinished_running
        ),
        (1, 10, 1, 0)
    );
    assert_eq!(result.tasks[1].started_tick, None); // No promotion at horizon.
}

#[test]
fn worker_and_zero_queue_limits_are_independent_of_serving_capacity() {
    let mut scenario = fixture::shared_serving();
    scenario.worker_slots = 1;
    scenario.service_slots = 2;
    for result in compare(&scenario).unwrap() {
        check_conservation(&scenario, &result);
        assert_eq!(result.peak_in_service, 1);
        assert_eq!(result.peak_queued, 0);
        assert_eq!(result.makespan_ticks, Some(36));
        assert_eq!(result.population.rejections, 0);
    }
    scenario.worker_slots = 4;
    scenario.service_slots = 1;
    scenario.queue_capacity = 0;
    let results = compare(&scenario).unwrap();
    for result in &results {
        check_conservation(&scenario, result);
    }
    assert!(results[0].population.rejections > 0);
    assert_eq!(results[1].population.rejections, 0);
}

#[test]
fn future_arrivals_and_variable_durations_remain_deterministic_and_bounded() {
    let mut scenario = fixture::shared_serving();
    scenario.service_slots = 2;
    scenario.queue_capacity = 2;
    scenario.worker_slots = 5;
    for (index, task) in scenario.tasks.iter_mut().enumerate() {
        task.service_ticks = 1 + (index % 5) as u64;
        task.arrival_tick = (index % 3) as u64;
    }
    let first = compare(&scenario).unwrap();
    assert_eq!(first, compare(&scenario).unwrap());
    for result in first {
        check_conservation(&scenario, &result);
    }
    scenario.tasks[11].arrival_tick = scenario.horizon_ticks;
    let result = simulate(&scenario, Policy::CapacityRoundRobin).unwrap();
    check_conservation(&scenario, &result);
    assert_eq!(result.tasks[11].status, Status::Pending);
    assert_eq!(result.tasks[11].attempts, 0);
    assert_eq!(result.population.unfinished, 1);
}

#[test]
fn retry_delay_prevents_busy_retry_and_exhausts_at_a_finite_bound() {
    let mut scenario = fixture::shared_serving();
    scenario.tasks.truncate(3);
    scenario.tasks[0].service_ticks = 100;
    scenario.queue_capacity = 0;
    scenario.horizon_ticks = 8;
    scenario.retry_delay_ticks = 3;
    scenario.max_attempts = 3;
    let result = simulate(&scenario, Policy::FixedFifo).unwrap();
    check_conservation(&scenario, &result);
    assert_eq!(result.population.failed, 2);
    assert_eq!(result.population.rejections, 6); // Each rejected at 0, 3, 6.
    scenario.horizon_ticks = 6;
    let result = simulate(&scenario, Policy::FixedFifo).unwrap();
    assert_eq!(result.population.failed, 0); // No attempt at the horizon.
    assert_eq!(result.population.rejections, 4);
}

#[test]
fn malformed_or_unbounded_scenarios_are_rejected() {
    let base = fixture::shared_serving();
    let mut invalid = base.clone();
    invalid.tasks[1].id = invalid.tasks[0].id.clone();
    assert!(compare(&invalid).is_err());
    invalid = base.clone();
    invalid.worker_slots = 0;
    assert!(validate(&invalid).is_err());
    invalid = base.clone();
    invalid.queue_capacity = 65;
    assert!(validate(&invalid).is_err());
    invalid = base.clone();
    invalid.retry_delay_ticks = 0;
    assert!(validate(&invalid).is_err());
    invalid = base.clone();
    invalid.max_attempts = 0;
    assert!(validate(&invalid).is_err());
    invalid = base.clone();
    invalid.tasks[0].service_ticks = 0;
    assert!(validate(&invalid).is_err());
    invalid = base;
    invalid.horizon_ticks = 0;
    assert!(validate(&invalid).is_err());
}
