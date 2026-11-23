# Requirement Spec: Independently Accepted Whole-Task Throughput and Total Cost (`#3`)

## Requirement: independent acceptance over a frozen task corpus
Every throughput comparison SHALL freeze a finite task corpus, task contract, expected check, input identities, and admission/time/resource budgets, and evaluate outputs through an independent checker separate from the compared policy or backend's self-reported success claim.

### Scenario: checker failure modes and identity crossing
Given wrong output, partial result, stale or crossed task identity, and checker failure, none of those outcomes SHALL count as accepted tasks.

### Scenario: deduplication of retries and duplicate acknowledgements
Given duplicate responses, retries, or duplicate checker acknowledgements for the same planned task, accepted task count SHALL NOT exceed 1 for that task and failed attempt costs SHALL NOT be erased.

## Requirement: complete population, measured interval, and honest cost coverage
The complete planned population (`accepted`, `rejected`, `failed`, `timed_out`, `cancelled`, `unverified`, `unresolved`) SHALL be preserved with `accepted / planned` reported alongside completion-only latency.

### Scenario: unknown costs and zero accepted tasks
Absent cost counters SHALL remain `Unknown` rather than `0`. When zero tasks are accepted, `cost_per_accepted_task` SHALL be reported as `undefined_zero_accepted` rather than zero or infinity.

### Scenario: physical throughput gating
`accepted_tasks_per_measured_second` SHALL be populated only for qualified `live_measurement` runs with declared timing provenance and uncertainty; synthetic and contract-harness runs SHALL keep wall-clock throughput absent.

## Requirement: agent trace replay and complete-job metrics
Multi-request agent jobs SHALL preserve source-bound job/task/attempt identities, request dependencies, branch/synchronization points, tool delays, and history transformations.

### Scenario: multi-request job counting and content-dependent divergence
Given a multi-request job, individual service requests SHALL NOT be counted as accepted tasks. If runtime output diverges from a scripted branch precondition, the runner SHALL NOT silently reuse the incompatible scripted branch. Open-loop scripted replay, closed-loop execution, and independent task checking SHALL remain distinct evidence classes.
