# Shared-serving comparison requirements

## Requirement: matched bounded workload

The runner SHALL compare the named policies over the same explicit task population, capacities, retry rules and horizon. The seed SHALL have finite validated bounds and deterministic ordering.

### Scenario: one constrained service

Given 12 tasks across two campaigns, four worker slots, one service slot and one queued request slot, when each policy runs, service, queue and worker occupancy remain within their separate limits and all planned tasks remain represented.

## Requirement: complete outcome accounting

The result SHALL distinguish completed, terminal failed and unfinished tasks. Event times SHALL remain absent when the corresponding event did not occur. Subset latency metrics SHALL expose their denominators.

### Scenario: work unfinished at the horizon

Given a horizon insufficient for all tasks, when the simulation stops, unfinished tasks remain in results and all-task completion makespan is absent. Completion exactly at the horizon counts; no new dispatch occurs there.

### Scenario: retry budget exhausted

Given repeated rejection and a finite attempt budget, when the budget is exhausted, the task fails explicitly with its attempted/rejected work retained. Rejection does not occupy a worker or silently reset the budget.

## Requirement: fair comparison and truthful units

The runner SHALL label ticks and completions as synthetic. Policy names SHALL describe local reference models, without claiming live owner policy implementation or physical performance.

### Scenario: capacity guard changes rejection behavior

Given exact simulated service capacity, when a capacity-aware arm runs, it avoids dispatches that cannot enter the modeled service. The report does not interpret this as measured provider admission or a reservation guarantee.

## Requirement: reproducible bounded publication

The CLI SHALL require a fresh output directory with an existing parent and SHALL write inputs, results, summary and the completion marker in that order. Existing results SHALL not be overwritten.

### Scenario: repeated fixture

Given the same supported build and authored input, when two fresh runs complete, their deterministic result artifacts agree. This outcome establishes local repeatability only.

### Scenario: incomplete publication

Given a failure while producing artifacts, when the output is inspected, an absent `COMPLETE` marker prevents the directory from being described as a complete artifact set. A marker does not claim all tasks completed.
