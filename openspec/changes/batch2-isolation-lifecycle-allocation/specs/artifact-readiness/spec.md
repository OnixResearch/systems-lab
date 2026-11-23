# Requirement Spec: Phase-Decomposed Artifact Readiness Benchmark (`#12`)

## Requirement: nine-phase decomposition with CPU/elapsed separation
The benchmark SHALL capture `queue_admission`, `evaluation_preflight`, `metadata_lookup`, `download`, `decompression_import`, `materialization_guest_hydration`, `boot_or_command_readiness`, `execution`, and `cache_save_publication` separately, preserving missing phases as `Unknown` (never `0`), reconciling elapsed totals with `#10`'s exclusive partition, and keeping elapsed time strictly separate from user/system CPU time.

### Scenario: workload controls, phase-delay attribution, and optimization gating
A small-bytes/many-files control SHALL expose materialization cost separately from download bytes; a cold/warm control SHALL separate hydration from execution; unimplemented remote tiers SHALL remain `Unsupported`; and a deliberately injected delay in an observed phase SHALL be attributed strictly to that phase rather than compilation/execution. Comparable cohorts SHALL report sample counts, medians, tails, and exact integer ECDF/quantile summaries, reject changed runner mixes or reduced semantic work, preserve failed/incomplete attempts, and evaluate one predeclared optimization threshold including an honest `no-go` outcome when savings are negligible or retention/complexity costs dominate.
