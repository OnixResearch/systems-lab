# Issue #1: Controlled Two-Client Shared-Serving Fixture Report

- **Device-free evidence class**: `bounded_contract_harness`
- **Physical runtime gate**: `unavailable_external_runtime` (kept strictly separate)
- **Wall-clock throughput**: `unsupported` (logical ticks never become tasks/second)
- **Scoped outcome**: `inconclusive` (physical host qualification pending)

| Scenario | Order | Prep | Arm | Planned | Completed | Rejected | Waiting | Failed | TimedOut | Unresolved | Cleanup |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `two-clients-one-service` | AB | `cold` | `fixed-baseline` | 4 | 2 | 2 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `two-clients-one-service` | AB | `cold` | `capacity-aware` | 4 | 2 | 0 | 2 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `two-clients-one-service` | AB | `declared_warm` | `fixed-baseline` | 4 | 2 | 2 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `two-clients-one-service` | AB | `declared_warm` | `capacity-aware` | 4 | 2 | 0 | 2 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `two-clients-one-service` | BA | `cold` | `capacity-aware` | 4 | 2 | 0 | 2 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `two-clients-one-service` | BA | `cold` | `fixed-baseline` | 4 | 2 | 2 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `two-clients-one-service` | BA | `declared_warm` | `capacity-aware` | 4 | 2 | 0 | 2 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `two-clients-one-service` | BA | `declared_warm` | `fixed-baseline` | 4 | 2 | 2 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `delayed-readiness` | AB | `cold` | `fixed-baseline` | 4 | 0 | 4 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `delayed-readiness` | AB | `cold` | `capacity-aware` | 4 | 4 | 0 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `full-queue` | AB | `declared_warm` | `fixed-baseline` | 4 | 1 | 3 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `full-queue` | AB | `declared_warm` | `capacity-aware` | 4 | 1 | 0 | 3 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `stale-generation` | AB | `declared_warm` | `fixed-baseline` | 4 | 2 | 0 | 0 | 2 | 0 | 0 | `cleaned_experiment_resources` |
| `stale-generation` | AB | `declared_warm` | `capacity-aware` | 4 | 2 | 0 | 0 | 2 | 0 | 0 | `cleaned_experiment_resources` |
| `cleanup-failure` | single | `declared_warm` | `capacity-aware` | 4 | 4 | 0 | 0 | 0 | 0 | 0 | `cleanup_failed_retained` |
| `soft-affinity-load-escape-transfer-free` | AB | `declared_warm` | `fixed-baseline` | 4 | 2 | 2 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `soft-affinity-load-escape-transfer-free` | AB | `declared_warm` | `capacity-aware` | 4 | 4 | 0 | 0 | 0 | 0 | 0 | `cleaned_experiment_resources` |
| `post-dispatch-unresolved-control` | single | `declared_warm` | `fixed-baseline` | 4 | 0 | 0 | 0 | 0 | 0 | 4 | `cleaned_experiment_resources` |

Contract harness demonstrates capacity-aware arm avoids delayed-readiness and full-queue pre-dispatch rejections and exercises transfer-free soft-affinity escape, while stale generations and cleanup failures remain retained. Physical performance remains Inconclusive/Unsupported until Spark NixOS and Inference Lab live hosts are qualified.
