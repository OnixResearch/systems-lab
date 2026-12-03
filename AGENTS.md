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

## Engineering & Code-Quality Invariants

- **Move bug classes to compile-time errors**: Whenever fixing a runtime bug caused by a silent fallback (`sentinel_fallback`), wildcard catch-all (`_ =>`), implicit placeholder default (`explicit_defaults`), ignored `Result` / `#[must_use]` return value (`ignored_result`), unbounded buffer/collection growth (`unbounded_collection_growth`), stringly-typed dispatch, or swapped primitive arguments (`ambiguous_params`, `numeric_units`), encode the invariant in the type system so the bug class cannot compile again (exhaustive `match` over typed enums without silent wildcards, `const` invariant assertions, `#[must_use]` on fallible APIs, domain newtypes, explicit constructors, and bounded capacities).
- **Never paper over safety lints with suppressions**: Do not add new `#[allow(...)]` suppressions for bug-class lints (`catch_all_on_enum`, `foreign_enum_catch_all`, `state_machine_exhaustiveness`, `sentinel_fallback`, `ignored_result`, `unbounded_collection_growth`, `explicit_defaults`, `no_unwrap`, `no_panic`, `unchecked_narrowing`, `raw_arithmetic_overflow`). When touching a file with legacy suppressions, burn them down by fixing the root cause; once a lint reaches zero across a workspace, add it to the repo's CI / Octet forbidden-suppression ban list with a negative self-test.
- **Extract toward hexagonal / FCIS & share pure cores**: Whenever fixing a bug or editing a file, look for pure domain logic, state transitions, wire/data facts, or policies that can be extracted into a framework-free Functional Core behind explicit hexagonal ports/adapters (checked with Vein structural seams and Octet `core_source_scopes`). Share pure cores across components (e.g., server & client) instead of duplicating wire constants or rules, and keep the base runtime a composable engine with domain features built as plugins over engine ports.
- **Ratchet structural & concurrency bounds downward**: Treat schedule/concurrency ceilings (exclusive systems, sync barriers), structural seam ceilings (Vein), and file-size god-module boundaries as one-way ratchets — never raise a ceiling to work around a feature; instead convert to typed/parallel boundaries or decompose into cohesive submodules and tighten the ceiling constant when lowered.
- **Determinism at the core, effects at the shell**: Keep wall-clock time (`ambient_clock`), randomness (`ambient_random`), environment variables (`ambient_env`), and I/O at the imperative shell behind explicit ports/resources so pure cores remain deterministic and unit-testable without mocks, sockets, or GPUs.

## Cross-Repo Rising-Tide Mandate (`OnixResearch` Labs + `lattice` + `rsi-lab`)

- **Fix bugs, issues, and improvements upstream immediately**: Whenever running an experiment or workflow surfaces a bug, limitation, missing primitive, or ergonomic gap in *any* OnixResearch repository (`lattice`, `rsi-lab`, `compiler-lab`, `data-lab`, `environment-lab`, `inference-lab`, `memory-lab`, `research-lab`, `systems-lab`, `trace-lab`, `noble`), do **not** work around it with a one-off local hack — dispatch a swarm worker to fix/implement it cleanly upstream in the owning repo, verify with tests & lints, merge/push to `main`, and update `rsi-lab` (and affected Lattice DAGs/bridges) to consume the improved upstream primitive.
- **Turn live experiment failures into permanent regression tests & typed invariants**: Every real fault caught during live GPU/fleet runs (e.g., conditional `Merge(First)` skip-propagation, `fs.protected_hardlinks` ownership mismatches, cold-start health-probe timeouts, Mamba-2 batching jitter, public-smoke pass skipping, or zero-leak schema mismatches) must become a deterministic unit/integration test and compile-time invariant in the owning lab repo so rising tides raise all ships.
- **Orchestrate multi-stage campaigns as Lattice DAGs**: Prefer declarative Lattice Nickel workflows (`workflows/*.ncl`) calling atomic, idempotent lab CLIs/stages over monolithic imperative scripts so every run exercises Lattice custody, replay, and resumption end-to-end.
## Lattice-First Orchestration Mandate

- **Orchestrate multi-step & multi-lab workflows in Lattice (`*.ncl`), not Python or Bash glue:** Whenever a workflow chains two or more stages, invokes multiple `OnixResearch/*-lab` binaries, fans out parallel checks/arms, or branches on pass/fail/promotion gates, author and run it as a typed **Lattice Nickel DAG (`*.ncl`)** via `lattice` (calling compiled Rust lab CLIs directly from Lattice nodes, using native `Condition`, `Merge(All)`, and `Merge(First)` edges) rather than writing sequential Python or Bash orchestrator scripts.
- **Keep leaf helpers thin and atomic:** Python or shell scripts are strictly for single-node atomic compute/adapters (e.g., thin JSON formatting, GPU worker kernels, or single-stage unit logic), never for multi-stage pipeline orchestration, ad-hoc retry loops, or stringing together multiple lab tools.
- **Fix Lattice upstream when orchestration hits a gap:** If a workflow cannot be expressed cleanly in Lattice (e.g., missing node policy, timeout/resume behavior, or conditional merge edge case), apply the **Cross-Repo Rising-Tide Mandate** — fix it upstream in `OnixResearch/lattice` with regression tests and merge to `main` instead of falling back to Python/Bash orchestration.
