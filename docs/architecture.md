# Architecture and boundaries

## Seed architecture

The library evaluates an explicit workload and policy into deterministic task results and summary counters. It performs no provider discovery, I/O, clock reads or external effects. The CLI selects the authored fixture, evaluates the three reference policies, serializes the results and publishes a bounded output directory.

A task has an arrival, campaign and service duration. A successfully admitted request occupies one worker while either queued or executing. The service has independent running and queued limits. A rejected dispatch occupies no worker and may retry within explicit delay and attempt bounds. This is a chosen model, not a claim about every production worker or serving backend.

The four worker slots represent client concurrency only. No CPU instructions, tool time, process startup, token streaming, network, model residency, accelerator allocation or real output validation is modeled. The simulation sees exact current capacity and has no stale-observation protocol.

## Future adapter boundary

A measured experiment should retain the same explicit workload population while substituting a separately admitted execution adapter. It must record source revisions, configuration, effective limits, task identities, worker/execution bindings, service/deployment generations, observation provenance and complete outcomes. The seed does not yet expose this adapter API.

Do not turn a projection into a resource owner. Kiln can rank eligible work; the compute provider reserves resources; the serving owner accepts or rejects a request; Lattice dispatches an exact admitted binding; an independent task checker determines acceptance under the selected existing contract. Each fact needs its original identity and authority.

| Boundary | Existing owner work | Lab contribution |
| --- | --- | --- |
| Inventory/readiness | [Kiln #60](https://github.com/OnixResearch/kiln/issues/60) | Compare useful observations against actual admission/completion |
| Fair admission/queues/budgets | [Kiln #61](https://github.com/OnixResearch/kiln/issues/61) | Matched workload and policy experiments |
| Worker and model bindings | [Lattice #24](https://github.com/OnixResearch/lattice/issues/24) | Record and join exact identities; test composition |
| Compute reservations | [Aspen #42](https://github.com/brittonr/aspen/issues/42) | Observe authoritative receipts and shared accounting |
| Serving measurement | [Inference Lab #11](https://github.com/OnixResearch/inference-lab/issues/11) | Consume pinned protocol/observations; measure whole-task consequences |
| Live assembly | [Kiln #49](https://github.com/OnixResearch/kiln/issues/49) | Comparative experiment record over the qualified assembly |

These linked issues are design and delivery scopes. Their existence does not establish implemented or qualified integrations. The source review records what was actually inspected.

## State-sharing track

Molten already has a world benchmark rail and owner adapters. Systems Lab should consume those receipts or contribute a bounded comparison using them. Logical bytes, physical writes, object reuse, transferred bytes and retained objects are separate quantities. Exact snapshot descriptor validity does not prove clone realization or replay. Retention planning never authorizes deletion.

## Returning findings

Publish a scoped result for the exact cohort: improvement, no improvement, regression, or inconclusive. A useful result includes its failure population, cost and uncertainty, and a concrete owner issue if a change is justified. A benchmark winner is not automatically a production default.
