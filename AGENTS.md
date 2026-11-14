# Working in Systems Lab

## Purpose

Build bounded, reproducible comparative experiments about composition of existing systems. Read the architecture, protocol and pinned source review before changing a benchmark or adding an adapter.

Keep policy and simulation in a pure deterministic Rust core. Keep CLI parsing, file publication, process execution, clocks, network, credentials and measurement acquisition in explicit shells/adapters. Use pinned inputs and finite task, queue, retry, duration, output and resource bounds.

## Evidence rules

- Label synthetic ticks, scripted outcomes, replayed observations and live measurements distinctly. A simulated completion is not independently verified useful work.
- Retain every planned task, including rejected, failed, timed-out, cancelled, unresolved and unfinished outcomes. State the population and denominator for every average or rate.
- Keep intake, ready-work waiting, worker occupancy, service queues, resource reservations and service execution distinct. A worker count is not GPU capacity.
- Keep physical totals, observed use, policy allocatable capacity and reservations separate. Missing/stale measurements are unknown, never zero or free. Resolve shared backing-pool identity before summing memory or allocations.
- A completion marker means the artifact set was published. It does not establish successful workload completion or admissible production evidence.
- Do not report wall-clock throughput from logical ticks. Physical claims require a named instrument, independently checked output, hardware/backend cohort, complete costs and failures, and repeated matched runs.
- Repeated deterministic output is a reproducibility check; it is not statistical evidence or ChaosControl replay qualification.

## Boundaries

Do not create a production scheduler, fleet registry, inference router, runtime, storage engine or acceptance authority here. Kiln owns global admission and budgets; Lattice owns workflow/worker bindings; Molten and selected providers own allocations and effects; Inference Lab owns backend/serving measurement; Campaign owns reusable exploration policies; ChaosControl owns supported failure execution and replay.

An adapter consumes admitted, versioned owner contracts. Observe and execute only the explicitly selected experiment resources. Preserve generation, attempt, reservation and service identities across joins. Reconciliation must resolve uncertain effects before another attempt is authorized. Cancellation requested is not cancellation observed or physical release established.

Inspect actual pinned source and existing owner issues before proposing new behavior. Issues describe intended work, not implementation evidence. Source review alone is not executed integration. Import no production implementations simply to make a comparison available.

## Changes and validation

For a new experiment or semantic change, add or update an OpenSpec proposal, design, tasks and requirements first. Document the hypothesis, baseline, held-constant factors, changed factor, bounds, metric populations and explicit limitations. Update tasks only from observed evidence.

Use `cargo fmt --all --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, and the bounded benchmark. Use `nix flake check --no-update-lock-file` when Nix is available; distinguish configured platforms from executed ones. Test invariants and failure cases that matter to the changed behavior; do not broaden testing without a concrete risk.

Keep generated runs under ignored `runs/`. Never commit secrets, raw provider credentials, unrestricted private endpoints, or unbounded logs. Commit compact reviewed evidence only with exact provenance and limitations. Write a new output directory and publish `COMPLETE` last.
