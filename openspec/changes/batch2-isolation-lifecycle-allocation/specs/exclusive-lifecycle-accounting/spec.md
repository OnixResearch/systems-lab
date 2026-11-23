# Requirement Spec: Exclusive Lifecycle Accounting (`#10`)

## Requirement: conserved exclusive elapsed-time partition
Given a measured entity (`TaskAttempt`, `Worker`, or `Deployment`), clock basis, observation window `[start, end)`, and versioned priority tie-break policy, every elementary interval SHALL be assigned to exactly one exclusive category (`Preparation`, `QueueWait`, `Execution`, `Checking`, `Recovery`, `Cleanup`, `IdleOther`, or `UnknownCoverage`) such that `sum(exclusive durations) == declared_observed_elapsed_duration`. Overlapping event counters and resource-time integrals SHALL remain strictly separate.

### Scenario: edge-case traces and unknown coverage
Coincident events, nested phases (e.g., Inference #11 readiness overlapping Fabric #5 transfer), duplicate/out-of-order observations, interrupted tasks, and shared deployments SHALL conserve elapsed time without duplicating shared deployment cost. Missing endpoints or clock discontinuities SHALL populate `UnknownCoverage` and set `complete_accounting_claim_allowed = false`.

## Requirement: low-precision learning-cycle profile and offline semantic attribution
Learning-cycle accounting (RSI #88) SHALL bind parent/candidate generations, precision recipe, backend/kernel, seed cohort, finite budget, and frozen quality-plus-retention targets; non-reaching seeds SHALL be recorded as `FailedToTarget` or `BudgetExhaustedCensored` rather than omitted or fast completions. Default-off offline semantic cost attribution (Eunomia) SHALL render folded-stack/table elapsed widths strictly from the exclusive partition so category totals reconcile 100%, retain an `unclassified` bucket, keep absent token/currency counters explicit, strip sensitive payloads/paths, and never mutate source observations or acceptance authority.
