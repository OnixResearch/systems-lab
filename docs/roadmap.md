# Research roadmap

## Seed: make the comparison inspectable

Implement the authored shared-service simulation, full task accounting, explicit event ordering, bounded retries/horizon and reproducible output. Keep perfect simulated observations and scripted task completion visible. This seed validates experiment mechanics; it does not select production policies.

## First physical slice

1. Build a disposable shared-serving fixture and measurement adapter using Inference Lab's serving/lifecycle protocols. Pin two CPU clients and one selected model service, all effective limits and observation provenance.
2. Compose the existing Kiln/Lattice/Molten contracts under Kiln #49's assembly. Preserve exact worker, attempt, service and allocation identities. This is an experiment consumer, not another deployment controller.
3. Add independent whole-task acceptance and complete end-to-end time/cost accounting. Existing Kiln/Cairn implementation work may be a later task family; its SDLC and acceptance authority remain unchanged.

Only then compare physical throughput, latency and cost. A usable result can be no improvement or inconclusive.

## Admission and recovery

Use matched arrivals, service demand and total budgets to compare a named fixed baseline with capacity/fairness policies. Add delayed/stale observations, reservation races, heterogeneous task costs, campaign imbalance and parent/child accounting without changing the underlying production owners. Measure waiting tails and accepted outcomes alongside service utilization and rejected work.

Run bounded fault scenarios through a supported ChaosControl profile: interruption around dispatch, lost acknowledgements, worker loss and stale service generation. Retain unresolved effects and exact replay coverage. A seed repeated twice is not this qualification.

## State sharing and retention

Consume Molten's existing world benchmark rail for branch/mutate/diff/merge/export/replication/retention comparisons. Bind exact datasets/preparation and logical versus opaque cohorts. Independently observe physical writes, memory and time where supported; never turn planned deletion into cleanup authority.

## Cross-experiment evidence

Version the run manifest, bind source and adapter revisions, preserve task and failure populations, distinguish measured/derived/unknown costs, and add artifact integrity/validation before treating external evidence as accepted. Deterministic rerun, owner replay and statistical replication have distinct meanings.

Extraction into a reusable component requires repeated product-neutral evidence across credible consumers. A single fixture or a broad repo name is insufficient justification.

## Tracked work and sequence

| Issue | Bounded deliverable | Sequence |
| --- | --- | --- |
| [#1 Controlled shared serving](https://github.com/OnixResearch/systems-lab/issues/1) | Two clients, one disposable service, source-bound measurements | First physical fixture; coordinate Inference Lab/Spark contracts |
| [#2 Owner composition](https://github.com/OnixResearch/systems-lab/issues/2) | Exact Kiln/Lattice/Molten bindings and joined outcomes | After relevant owner contracts and assembly are qualified |
| [#3 Accepted task throughput](https://github.com/OnixResearch/systems-lab/issues/3) | Independent checks, complete task populations, end-to-end time/cost | Build with #1; required before useful-throughput claims |
| [#4 Admission and fairness](https://github.com/OnixResearch/systems-lab/issues/4) | Matched budgets, heterogeneous demand and stale observations | Fixture work can start now; physical comparisons consume #1–#3 |
| [#5 Fault recovery/replay](https://github.com/OnixResearch/systems-lab/issues/5) | One supported ChaosControl profile and exact recovery evidence | Needs the selected owner composition and profile qualification |
| [#6 Sharing and retention](https://github.com/OnixResearch/systems-lab/issues/6) | One comparison through Molten's existing benchmark rail | Independent track; retain separate logical/opaque cohorts |
| [#7 Comparative evidence](https://github.com/OnixResearch/systems-lab/issues/7) | Versioned manifests, integrity, cohort and cost validation | Develop with #1–#3; common prerequisite for accepted external reports |

These issues describe future work. A filed issue or valid profile is not implementation, live-capacity or performance evidence.
