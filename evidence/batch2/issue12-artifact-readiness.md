# Issue #12: Phase-Decomposed Artifact Readiness Benchmark

- **Local execution class**: `bounded_contract_harness`
- **Live Nix/hosted cache runtime**: `unavailable_external_runtime`
- **Phase-delay attribution**: injected materialization delay isolated strictly to `materialization_guest_hydration` (never compilation/execution)
- **Optimization gate**: `no_go_negligible_or_cost_dominated` (`340 bps < 1500 bps` predeclared threshold)

## Cohort Quantiles (Exact Integer Ticks; Missing Phases Kept `Unknown`)

| Cohort | Tier | Archive bytes | Files/Symlinks | Completed/Planned | Median | p90 | Max |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `small-bytes-many-files-cold-local` | `cold_local` | 2097152 | 4000/1500 | 4/5 | 57 | 59 | 63 |
| `small-bytes-many-files-warm-local` | `warm_local` | 2097152 | 4000/1500 | 5/5 | 19 | 19 | 21 |
| `large-bytes-few-files-admitted-remote` | `admitted_remote_object_tier` | 536870912 | 12/4 | 5/5 | 74 | 76 | 80 |
| `injected-materialization-delay-control` | `cold_local` | 2097152 | 4000/1500 | 4/5 | 77 | 79 | 83 |
| `cache-miss-full-build` | `cache_miss_full_build` | 2097152 | 4000/1500 | 3/3 | 69 | 69 | 71 |
| `unimplemented-tier-explicit-unsupported` | `unimplemented_remote_tier` | 2097152 | 4000/1500 | 0/2 | n/a | n/a | n/a |
