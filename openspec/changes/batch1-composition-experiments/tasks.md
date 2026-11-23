# Implementation tasks: Batch 1 (`#1`–`#7`)

Checkboxes are updated ONLY after observing the corresponding implementation, test pass, and validation evidence.

- [x] Author OpenSpec proposal, design, tasks, and requirement specs for `#1`–`#7` before implementation.
- [x] Implement pure Rust SHA-256 (`src/sha256.rs`) and deterministic JSON codec/validator (`src/json.rs`) with NIST and round-trip unit tests.
- [x] Implement `#7` (`src/evidence.rs`): versioned manifest (`systems-lab.manifest.v2`), `EvidenceValue`, artifact SHA-256 integrity & completeness verification, cohort compatibility & secret/path leak checks, synthetic re-evaluation, adapter validation, and domain-separated memory-integrity (ECC) fixtures.
- [x] Implement `#1` (`src/serving_fixture.rs`): controlled two-client shared-serving adapter contract, paired cold/warm trials, delayed readiness, full queue, stale generation, cleanup failure, transfer-free soft-affinity/load-escape, and explicit `unavailable_external_runtime` separation.
- [x] Implement `#2` (`src/composition.rs`): Kiln/Lattice/Molten identity joins, resident single-counting, no-model/hosted-API controls, projection vs authoritative race reconciliation, multi-harness contract comparison, and read-only Lockstep cohort drift preflight.
- [x] Implement `#3` (`src/throughput.rs`): frozen corpus, independent checker, full population conservation, retry/duplicate-ack deduplication, `Unknown` cost coverage & zero-accepted handling, and agent trace replay complete-job metrics with content-dependent branch guards.
- [x] Implement `#4` (`src/fairness.rs`): matched-budget workload families, campaign fairness units, stale/missing/out-of-order capacity & reservation debit fixtures, and heterogeneous capacity-normalized / length-aware / PAIR-like / conditional Dynamo KV-affinity arms.
- [x] Implement `#5` (`src/recovery.rs`): ChaosControl profile qualification gate, intended vs observed fault reconciliation, Propolis cold-restart/restore/blocked-handoff cohorts, and Secure Exclaves / revocation-checkpoint paired arms with independent sink inspection.
- [x] Implement `#6` (`src/storage.rs`): Molten benchmark rail sharing/retention comparison across logical & opaque cohorts, independent host instrumentation separation, protected-object deletion rejection, and scoped threshold recommendation.
- [x] Extend CLI (`src/main.rs`) with bounded subcommands while preserving `benchmark --out` byte-identical to `evidence/bootstrap/`.
- [x] Add comprehensive adversarial tests covering every invariant, failure mode, control, and CLI contract across `#1`–`#7`, preserving all 11 existing seed tests.
- [x] Generate deterministic retained evidence under `evidence/batch1/` with SHA-256 `manifest.json` and empty `COMPLETE` last, verified byte-identical across 2 independent runs and zero home-path leaks.
- [x] Pass `cargo fmt --all --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked --all-targets`, `cargo test --locked --doc`, and `nix flake check --no-update-lock-file --option builders ''`.
- [x] Pass adversarial audit by `@sys-lab-b1-verifier`.
