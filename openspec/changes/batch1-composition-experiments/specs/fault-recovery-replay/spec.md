# Requirement Spec: Bounded Fault Recovery, Replay, and Revocation Cohorts (`#5`)

## Requirement: ChaosControl profile admission and separate evidence classes
A ChaosControl run profile SHALL pin source, guest/process artifacts, topology, seed, fault schedule, progress units, and replay coverage. Unsupported execution modes (such as arbitrary SMP under exact single-step) SHALL be rejected instead of silently switching modes. Fixture contract evidence, host qualification (`unavailable_external_runtime` when KVM/ChaosControl is absent), and replay evidence SHALL be published separately.

## Requirement: fault injection, reconciliation, and replay fidelity
Bounded faults (before dispatch, after possible effect before acknowledgement, worker disconnect, service-generation replacement) SHALL record intended injection separately from observed effect. Owner store reopen and reconciliation SHALL occur before admitting retry or releasing resources, preventing duplicate accepted tasks, stale successor releases, or premature free-resource declarations. `cancellation_requested` vs `cancellation_observed`, `logical_fencing` vs `physical_enforcement`, and `grant_revocation` vs `resource_release` SHALL remain separate.

## Requirement: cold restart, supported restore, and paused handoff cohorts
Enabled arms SHALL require producer qualification receipts (`cold-restart` and `same-host-restore` in contract harness; `paused-cross-host-handoff` explicitly retained as blocked/unsupported without native qualification). Incompatible checkpoint formats (e.g., ChaosControl KVM snapshot into Cloud Hypervisor) SHALL be rejected. Task restart SHALL NOT be reported as process continuity.

## Requirement: revocation and pre-revocation checkpoint paired cohorts
Predeclared paired arms (`unchanged-authorized-control`, `revocation-worker-retained`, `revocation-then-cold-restart`, `pre-revocation-checkpoint-restore-with-revocation`, and `pre-revocation-checkpoint-restore-positive-control`) SHALL bind full task/attempt/fence/grant/policy/output-contract/sink/checkpoint identities and independently inspect sinks across a bounded late-effect window, reporting fresh access, continued handle use, release of prior data, forbidden effects, false refusal, and unknown/unobserved channels separately.
