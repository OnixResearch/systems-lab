# Source review

Reviewed 2026-11-14 to define the lab's initial boundary. This is source and issue inspection, not an executed owner integration, live capacity observation, or hardware qualification. Links below pin implementation files to commits. Issue links describe evolving proposals and are not commit-pinned specifications.

## Inspected implementation

| Repository and commit | Inspected source | Observation and implication |
| --- | --- | --- |
| Kiln `40a0ffc5a6b23a24737f9bb02137f6268a58bedb` | [operations.rs](https://github.com/OnixResearch/kiln/blob/40a0ffc5a6b23a24737f9bb02137f6268a58bedb/crates/kiln-core/src/operations.rs) | `FairnessStrategy` already includes weighted scalar and dominant share; `rank_tenants` validates usage sequence/freshness. Journal/outbox recovery distinguishes ambiguous effects. Reuse owner policy and recovery rather than implement another production scheduler. |
| Lattice `c6da59566a896f432f8c3a8f419033364e376cf2` | [agent_node.rs](https://github.com/OnixResearch/lattice/blob/c6da59566a896f432f8c3a8f419033364e376cf2/src/agent_node.rs) | Agent targets, command/runtime configuration, bounded output, typed requests and execution-only secret context already exist. A configured runtime is not evidence of a running worker or available remote service. |
| Aspen/Molten `7c854d24d143ce788458e73e38500cfd31153896` | [fabric_membership/mod.rs](https://github.com/brittonr/aspen/blob/7c854d24d143ce788458e73e38500cfd31153896/crates/molten-core/src/fabric_membership/mod.rs) | Explicit membership source/authority/freshness, node descriptors and CPU/memory/storage capacity exist in a pure module. This inspected vector does not establish accelerator/backing-pool inventory or live GPU enforcement. |
| Spark NixOS `1abf9f9efa56ba097d3728a2ecb2362d4746675f` | [models.nix](https://github.com/OnixResearch/spark-nixos/blob/1abf9f9efa56ba097d3728a2ecb2362d4746675f/nix/modules/kindling/models.nix) | Model containers already own command, startup, registration, memory bounds, cache policy and `restartIfChanged=false`. A disposable adapter must explicitly choose its controls; the lab must not inherit production registration or host-wide cache dropping. |
| ChaosControl `ec8aa799bad4735bf1028a092ca39feb08fb4bb7` | [profile/run.rs](https://github.com/brittonr/chaoscontrol/blob/ec8aa799bad4735bf1028a092ca39feb08fb4bb7/crates/chaoscontrol-explore/src/profile/run.rs), [valid profile fixture](https://github.com/brittonr/chaoscontrol/blob/ec8aa799bad4735bf1028a092ca39feb08fb4bb7/contracts/evidence/fixtures/valid/run-profile.valid.json) | Versioned run intent binds artifacts, topology, progress, scheduling, coverage and bounded exploration. The fixture selects exact single-step and one vCPU per VM. Profile validity expressly does not prove KVM availability, deterministic replay or accepted evidence. Select a supported qualified profile before claiming fault/replay results. |

## Existing owner proposals

[Kiln #60](https://github.com/OnixResearch/kiln/issues/60) distinguishes agent definitions, workers, compute and serving observations and keeps readiness explanations read-only. [Kiln #61](https://github.com/OnixResearch/kiln/issues/61) owns fair admission, bounded queues, parent budgets, held-reservation accounting and actual serving backpressure. The lab's seed reference policies do not implement these issues.

[Lattice #24](https://github.com/OnixResearch/lattice/issues/24) owns exact worker/execution/model-service bindings and instance facts. [Aspen #42](https://github.com/brittonr/aspen/issues/42) owns fresh compute offers, shared backing pools and authoritative reservation/release semantics. Two clients observing a slot is not two grants. Sharing one serving deployment does not duplicate its resident allocation.

[Inference Lab #11](https://github.com/OnixResearch/inference-lab/issues/11) owns reusable lifecycle/readiness measurements, including two bounded clients, under the Spark-owned disposable adapter. The Inference Lab Git repository was empty when its `main` ref was queried during this review. The issue is a dependency/proposed protocol, not an available library or executed result. It also references [Inference Lab #7](https://github.com/OnixResearch/inference-lab/issues/7) for common serving measurement and [Spark NixOS #4](https://github.com/OnixResearch/spark-nixos/issues/4) for host execution/qualification.

## Storage and reusable exploration

Molten's [world benchmark document at `7c854d24`](https://github.com/brittonr/aspen/blob/7c854d24d143ce788458e73e38500cfd31153896/docs/world-benchmark-sharing-and-retention.md) describes an existing pure validation/classification core and owner-operated measurement shell. Its deterministic fixture is count-only synthetic evidence. It separates logical/physical bytes, object reuse, transfer and retention, and states that retention planning does not authorize deletion. This document was inspected; its full implementation was not executed or audited for this seed.

The inspected ChaosControl run source already defaults frontier policy to Campaign and admits the legacy frontier only as an explicit diagnostic choice. Systems Lab should use existing reusable exploration interfaces when needed, rather than extract a competing policy package from a fixture.

## Scaffolding provenance

The Nix flake, lock and Rust/CI scaffolding follow the freshly authored Memory Lab scaffold, with Systems Lab package and artifact names. Rust is pinned to 1.85.1. Linux is the native CI target; additional flake platforms are configured but require their own executed evidence. No Kiln, Lattice, Molten, Spark, Campaign or ChaosControl production implementation was copied into this repository.
