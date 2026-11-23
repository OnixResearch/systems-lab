# Requirement Spec: Causal Fan-Out Backpressure vs Local Queue Controls (`#16`)

## Requirement: matched aggregate caps with source-attributed causal accounting
The comparison SHALL evaluate local queue flow control against source-attributed causal work credits over the same finite branching event graph, workers, offered arrivals, and hard aggregate event, byte, concurrency, retry, and duration caps. Event credits and bytes SHALL remain separate units (distinct from GPU allocations, token budgets, and monetary cost), and an independent checker SHALL verify `outstanding == issued - settled` per source from retained raw issuance/settlement events.

### Scenario: fan-out, noisy-vs-quiet, cancellation, and cyclic feedback probes
The workload SHALL exercise a no-fan-out control, expansion bursts and deep fan-out, a noisy source beside a quiet source, slow consumers with variable payloads, cancellation with queued descendants and failed branches/late delivery, and a bounded cyclic feedback graph capable of exposing credit deadlock or threshold oscillation. Logical credit settlement on cancellation SHALL remain separate from physical termination and external reconciliation obligations.

### Scenario: minimal accounting-bug counterexamples
The independent accounting checker SHALL detect and retain replayable minimal counterexamples for an omitted child charge, a duplicate settlement refund, lost cancellation debt, and incorrect source attribution.
