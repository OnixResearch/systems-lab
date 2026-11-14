# Systems Lab synthetic shared-serving report

All durations are logical ticks in an authored deterministic development model.

| Policy | Completed/planned | Failed | Unfinished | Attempts | Rejections | Makespan (ticks) |
| --- | --- | --- | --- | --- | --- | --- |
| fixed-fifo | 12/12 | 0 | 0 | 177 | 165 | 36 |
| capacity-fifo | 12/12 | 0 | 0 | 12 | 0 | 36 |
| capacity-round-robin | 12/12 | 0 | 0 | 12 | 0 | 36 |

## Campaign observations

Mean fields are exact sum/count fractions, not percentages.

| Policy | Campaign | Completed/planned | Mean admission wait | Mean service queue wait | Mean completion latency | First completion | Last completion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| fixed-fifo | campaign-a | 6/6 | 30/6 | 15/6 | 63/6 | 3 | 18 |
| fixed-fifo | campaign-b | 6/6 | 135/6 | 18/6 | 171/6 | 21 | 36 |
| capacity-fifo | campaign-a | 6/6 | 30/6 | 15/6 | 63/6 | 3 | 18 |
| capacity-fifo | campaign-b | 6/6 | 135/6 | 18/6 | 171/6 | 21 | 36 |
| capacity-round-robin | campaign-a | 6/6 | 75/6 | 15/6 | 108/6 | 3 | 33 |
| capacity-round-robin | campaign-b | 6/6 | 90/6 | 18/6 | 126/6 | 6 | 36 |

Admission wait is measured only for admitted tasks; service queue wait only for started tasks; completion latency only for completed tasks. Failed/unfinished tasks stay in the population and raw rows. Makespan is defined only when every planned task completes, from origin tick zero. A completion at the horizon is counted; no new request is dispatched at the horizon.

Capacity-aware policies use exact current modeled capacity. Admission rejection is instantaneous in this model, releases the worker immediately, and costs one recorded attempt; retries wait at least the configured delay. This does not measure real backpressure, CPU cost, stale telemetry, or serving overhead. The fixed arm can issue several instantaneous rejected attempts within one tick.

Completion means a simulated service duration elapsed. It is not independent validation of a useful task output. No Kiln, Lattice, Molten, model server, GPU, or fault runner was executed. These observations do not rank production schedulers or establish general fairness or physical throughput. Round-robin rotates campaign task admissions; it does not equalize service time.

`inputs.json` retains the complete common scenario; `results.json` retains every task and campaign. Suite/package labels are not content hashes; source revision is explicitly unrecorded. Presence of the empty `COMPLETE` marker means the artifact set was published, not that every task completed or produced correct output.
