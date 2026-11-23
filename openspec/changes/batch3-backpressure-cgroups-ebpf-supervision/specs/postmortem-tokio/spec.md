# Requirement Spec: Hansei Postmortem Tokio Diagnosis (`#20`)

## Requirement: external expected-state oracle and exact capture provenance
The experiment SHALL compare ordinary logs/native stack inspection against pinned Hansei (`2f7defed`, MPL-2.0) on disposable synthetic Linux Tokio fixtures (`current_thread` and `multi_thread` controls) using an independent external expected-state oracle covering channel wait, timer wait, lock contention, deliberately blocked runtime worker, benign parked idle worker, and mid-poll torn task state. Every capture SHALL pin exact executable SHA-256, build-id, Cargo lock digest, build profile/options, and `.tinfo`/DWARF identity without silent substitution.

### Scenario: classification separation and mandatory refusal negative controls
Results SHALL record expected, discovered, classified, unclassified, missing, and possibly-torn task states separately, SHALL NOT label benign parked workers as deadlocks, and SHALL measure capture cost, retained core bytes, and analysis cost separately from workload time. Intentionally wrong binary/debug pairs, missing v0 symbols, truncated cores, unsupported runtime layouts, and unavailable capture/analysis SHALL produce explicit refusal, failure, or inconclusive outcomes — never an empty successful result.
