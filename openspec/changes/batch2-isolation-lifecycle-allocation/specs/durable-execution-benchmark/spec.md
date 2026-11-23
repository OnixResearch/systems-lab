# Requirement Spec: Reproducible Molten–Golem Durable Execution Benchmark (`#11`)

## Requirement: pinned manifest and semantic contract qualification before timing comparison
The single-host process-restart benchmark SHALL pin workload specification, adapter revisions/configs, persistence/flush mode, acknowledgement boundary, retry/idempotency policy, storage cohort, preparation mode, repetitions, limits, and fault schedule. Both Molten and Golem comparator adapters SHALL pass the shared semantic contract — surviving process restart for acknowledged keyed updates, deduplicating repeated operation IDs, handling interruption around acknowledgement and uncertain outcomes, and matching state readback — before any timing comparison is permitted.

### Scenario: negative controls and non-comparable cohort rejection
An in-memory volatile baseline and a queue-acceptance acknowledgement substituted for durable commit SHALL fail semantic qualification and be excluded from comparable rankings. Substituted artifacts, missing samples, hidden warm state, weaker/unknown durability, and mismatched cohorts SHALL be rejected, preserving Aspen's structural cross-runtime ranking guard. Process-restart evidence SHALL explicitly state it does not establish power-loss or cross-host durability.
