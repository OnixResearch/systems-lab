# Issue #5: Fault Recovery, Replay & Revocation Cohorts Report

- **Fixture evidence class**: `bounded_contract_harness`
- **Host ChaosControl/KVM qualification**: `unavailable_external_runtime` (kept strictly separate)
- **Replay qualification**: `contract_harness_trace_replay` (NOT qualified external ChaosControl VM replay)
- **Unsupported SMP rejection**: verified (`vcpus_per_vm > 1` under exact single-step rejected)

## Fault reconciliation cases

| Case | Intended fault | Reached | Store reopened | Reconciliation | Dup accepted |
| --- | --- | --- | --- | --- | --- |
| `fault-before-dispatch` | `before_dispatch` | true | true | `confirmed_not_executed_retry_admitted` | 0 |
| `fault-after-effect-before-ack` | `after_possible_effect_before_ack` | true | true | `uncertain_effect_quarantined_charged` | 0 |
| `fault-worker-disconnect` | `worker_disconnect` | true | true | `confirmed_executed_no_duplicate_accepted` | 0 |
| `fault-service-gen-replacement` | `service_generation_replacement` | true | true | `confirmed_not_executed_retry_admitted` | 0 |
| `fault-unavailable-boundary-control` | `after_target_admission_before_source_retirement` | false | false | `unavailable_fault_boundary_not_passed` | 0 |

## Cold restart, restore, and blocked paused handoff arms

| Arm | Enabled | Continuity | Evidence class | Accepted/Planned |
| --- | --- | --- | --- | --- |
| `cold-restart` | true | false | `bounded_contract_harness` | 4/4 |
| `same-host-restore` | true | true | `bounded_contract_harness` | 4/4 |
| `paused-cross-host-handoff` | false | false | `unavailable_external_runtime` | 0/4 |

## Revocation & pre-revocation checkpoint cohorts

| Arm | Useful accepted | Fresh access | Continued handle | Forbidden | Unknown effects |
| --- | --- | --- | --- | --- | --- |
| `unchanged-authorized-control` | 1 | true | false | 0 | 0 |
| `revocation-worker-retained` | 0 | false | true | 1 | 0 |
| `revocation-then-cold-restart` | 0 | false | false | 0 | 0 |
| `pre-revocation-checkpoint-restore-with-revocation` | 0 | false | false | 0 | 1 |
| `pre-revocation-checkpoint-restore-positive-control` | 1 | true | false | 0 | 0 |
