# Requirement Spec: Controlled Two-Client Shared Serving (`#1`)

## Requirement: bounded serving adapter lifecycle
The adapter contract SHALL expose explicit `inspect_capabilities`, `prepare_experiment`, `execute_request`, `observe_service`, and `cleanup` phases with pinned model/config/backend/adapter/hardware identities and finite worker, service, queue, deadline, retry, and output limits.

### Scenario: experiment-owned resource isolation
Given a preparation request that attempts production endpoint registration, unrelated model eviction, or host-wide cache dropping, the adapter SHALL reject preparation before side effects occur.

## Requirement: matched paired trials and complete request accounting
Identical frozen two-client demand SHALL run through fixed-baseline and capacity-aware arms in counterbalanced order, separating cold and warm preparation, and retaining every planned request across `completed`, `rejected`, `waiting`, `failed`, `timed_out`, and `unresolved`.

### Scenario: prior probe is not current admission capacity
Given delayed readiness or a full queue where a prior listing or probe reported ready, admission decisions SHALL record observation provenance and retain rejected or waiting requests without converting logical ticks to wall-clock `tasks/second`.

### Scenario: stale generation and cleanup failure
Given a service generation change mid-trial or a cleanup failure after execution, the stale generation SHALL be rejected/recorded explicitly and the cleanup failure SHALL be retained without discarding workload outcomes.

### Scenario: transfer-free soft-affinity load escape
Given two eligible service instances with identical frozen same-model demand and a bounded load-escape threshold, the comparison SHALL record pre-dispatch rejection separately from post-dispatch uncertain outcomes with zero RDMA dependency.

### Scenario: unavailable physical runtime
When no qualified physical serving host is attached, the report SHALL separate `bounded_contract_harness` evidence from `unavailable_external_runtime` status rather than claiming live physical execution.
