# Experiment protocol

## Authored seed: `shared-serving-v1`

Twelve tasks arrive at logical tick 0. The first six belong to `campaign-a`, the next six to `campaign-b`. Every service duration is three ticks. There are four worker slots, one service slot and one queued request slot. Retry delay is one tick, maximum attempts is 64 per task, and the horizon is 64 ticks.

All policies receive the same task order, arrival times, durations, capacities, retry rules and horizon:

| Policy | Admission and ordering |
| --- | --- |
| `fixed-fifo` | Dispatch eligible pending tasks in authored FIFO order while worker slots permit; the service can reject when its running and queue limits are full |
| `capacity-fifo` | Dispatch in FIFO order only when exact simulated service/queue capacity is available |
| `capacity-round-robin` | Use the same capacity guard and alternate eligible campaigns; preserve order within each campaign |

A rejected admission is instantaneous in logical time: the dispatcher may scan and reject several pending tasks within one tick. Attempt counts are not CPU work or elapsed physical time. Round robin alternates campaign admissions by task count, not weighted service time or resource consumption. Equal three-tick tasks make that comparison easy to inspect; heterogeneous-cost fairness is unclaimed.

The capacity guard is perfect simulated information. It does not model stale telemetry or create a reservation protocol. Round robin is a local comparison arm, not weighted fairness, Dominant Resource Fairness, budget enforcement or starvation freedom for arbitrary workloads.

## Event ordering

At boundary `t`:

1. Complete service work ending at `t` and release its occupied worker.
2. If all tasks are terminal, stop; otherwise, if `t` equals the horizon, stop. Work finishing exactly at the horizon counts; no new work starts there.
3. Promote queued work into available service slots.
4. Dispatch eligible pending tasks according to the policy and remaining capacity.

An accepted running or queued request holds a worker until completion. A rejected dispatch releases/holds no worker, increments its attempt/rejection counters and becomes eligible no earlier than `t + retry_delay`. Exhausting the attempt limit yields a terminal failure. Pending, queued or running tasks at the horizon remain unfinished, with separate `unfinished_pending`, `unfinished_queued` and `unfinished_running` counters overall and per campaign. The full planned population remains in the output.

## Metric meanings

| Quantity | Meaning and population |
| --- | --- |
| Completed / failed / unfinished | Mutually exclusive outcomes covering all planned tasks |
| Attempts / rejections | Dispatch attempts and capacity rejections, including tasks that fail or remain unfinished |
| Accepted/start/completed ticks | Nullable event times per task; absent events remain absent |
| Admission wait | Accepted tick minus arrival, for accepted tasks only; retain its count |
| Service queue wait | Start tick minus accepted tick, for started tasks only; retain its count |
| End-to-end latency | Completion tick minus arrival, for completed tasks only |
| Campaign summaries | Completion count, first/last completion, and summed end-to-end latency with completed count as denominator |
| Peak service, queue and workers | Simulated occupancy maxima, each compared with its own configured bound |
| Completion makespan | Last completion time only when every planned task completes; otherwise absent |

Serialized event fields are `admitted_tick`, `started_tick` and `completed_tick`; waiting fields are `admission_wait_ticks` and `service_queue_wait_ticks`. `latency_ticks` is end-to-end completion latency. Population sums retain `admitted`, `started` and `completed` counts as their respective denominators. The report stores task phases and counts, not a per-attempt event trace. `observation_end_tick` is the boundary at which all tasks are terminal, or the configured horizon if unfinished work remains. It is not an elapsed physical time.

Averages over accepted/started/completed subsets must be read alongside full outcome counts. Excluding failed tasks from a latency mean cannot erase their cost or make a partial workload faster. Do not divide completions by ticks and label the result tasks/second. The seed has no task-output checker and does not report independently accepted throughput.

## Artifact interpretation

`inputs.json` preserves the fixture and all configured bounds. `results.json` preserves every policy's outcomes and metrics. `summary.md` is a human-readable projection. `COMPLETE` is written after the other artifacts. The output directory must be new; the parent is created explicitly by the caller. A failed publication can leave an incomplete directory without a marker and must not overwrite an existing run.

The report explicitly writes `source_revision: null` and `source_revision_status: "not_recorded"`. Scenario/package labels are not content hashes. Source hashes or a commit identity must be retained alongside a run before using it as source-bound evidence; future manifests will carry that binding.

A repeated seed run should reproduce the same result bytes. This checks deterministic implementation and publication. It does not reproduce external effects or establish deterministic system replay. There is no stochastic sample or confidence interval in this authored seed.

## Moving to physical measurement

A future controlled fixture must pin workload, source/adapter/backend/model identities, effective limits, task checker, measurement instruments and execution environment. Record whether clocks are comparable and bound clock uncertainty. Hold cache/residency, warm-up, input order and offered load comparable or make them explicit factors. Use paired or counterbalanced ordering, repeated trials and predeclared practical thresholds.

Measure useful accepted task completions over a named end-to-end interval, including queueing, retry, orchestration, checking and recovery. Retain unsuccessful and unresolved tasks in the planned-task denominator. Report cost per accepted result only with total/known/unknown cost coverage and a meaningful zero-success outcome. Token throughput, worker counts and service readiness are explanatory measurements, not substitute task outcomes.

The serving owner enforces aggregate admission. A separate queue per client is not a global bound. Physical model residency is charged once to its owner; caller request usage is separately attributed. Missing counters are unknown. Do not sum overlapping host/device/shared-memory counters or infer physical release from cancellation, timeout or heartbeat loss.

Real experiments require a scoped adapter with finite resource/time/output budgets and cleanup outcomes for experiment-owned resources. Profile admission, fixture correctness, source inspection and actual hardware qualification are separately recorded gates.
