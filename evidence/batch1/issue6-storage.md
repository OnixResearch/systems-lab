# Issue #6: Storage Sharing & Retention (Molten Benchmark Rail) Report

- **Evidence class**: `bounded_contract_harness` (structural count-only receipts)
- **Host physical instrumentation**: `unavailable_external_runtime` (`unknown`; logical bytes never substitute for host savings)
- **Protected-object safety**: `Pinned`, `Reachable`, `Quarantined` deletion candidates rejected
- **Authority**: `observation_only_no_deletion_or_release_authority`
- **Recommendation**: `retain-current`

| Row | Cohort | Arm | Prep | Operation | Status |
| --- | --- | --- | --- | --- | --- |
| `logical-cold-branch-baseline` | `logical_world` | `independent-copy-baseline` | `cold` | `branch_fan_out` | `observed` |
| `logical-cold-branch-candidate` | `logical_world` | `shared-cow-candidate` | `cold` | `branch_fan_out` | `observed` |
| `logical-warm-mutate-first` | `logical_world` | `shared-cow-candidate` | `declared_warm` | `mutate_first` | `observed` |
| `logical-warm-mutate-repeated` | `logical_world` | `shared-cow-candidate` | `declared_warm` | `mutate_repeated` | `observed` |
| `logical-diff-merge-conflict` | `logical_world` | `shared-cow-candidate` | `declared_warm` | `merge` | `observed` |
| `logical-replicate-reuse` | `logical_world` | `shared-cow-candidate` | `declared_warm` | `replicate` | `observed` |
| `opaque-snapshot-export` | `opaque_snapshot` | `shared-cow-candidate` | `cold` | `export` | `observed` |
| `opaque-snapshot-diff-unsupported` | `opaque_snapshot` | `shared-cow-candidate` | `cold` | `diff` | `unsupported` |
| `logical-export-failed-control` | `logical_world` | `shared-cow-candidate` | `declared_warm` | `export` | `failed` |

Host physical byte/duration/memory instrumentation is unavailable in this local contract fixture; retain-current until measured host observations across >= 2 credible product-neutral consumers exceed the 30% physical write reduction threshold.
