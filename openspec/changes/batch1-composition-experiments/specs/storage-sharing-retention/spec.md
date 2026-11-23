# Requirement Spec: Storage Sharing and Retention via Molten Benchmark Rail (`#6`)

## Requirement: pinned datasets and separate logical versus opaque cohorts
Storage sharing comparisons SHALL pin a finite dataset, cold versus declared warm preparation, explicit operation sequence (`branch`, `mutate_first`, `mutate_repeated`, `diff`, `merge`, `export`, `replicate`, `retention_plan`), repetitions, and baseline (`independent-copy`) versus candidate (`shared-cow-world`), keeping `logical` and `opaque_snapshot` cohorts strictly separate.

## Requirement: complete receipt provenance and independent host observation
Receipts SHALL preserve logical bytes, physical writes, new/reused objects, copied/mapped pages, traversed refs, compared keys/conflicts, transferred bytes, and retained/planned-deletion objects with provenance. Absent host instrumentation for physical bytes, duration, or peak memory SHALL remain `Unknown`; logical byte savings SHALL NEVER substitute for measured host savings. Unsupported and failed rows SHALL be retained.

## Requirement: protected-object safety and observation-only authority
`Pinned`, `Reachable`, and `Quarantined` objects SHALL NEVER be accepted as deletion candidates; any receipt proposing deletion of a protected object SHALL fail validation. Planned deletion SHALL remain observation-only and grant zero deletion or release authority. Exact snapshot descriptor validity SHALL NOT imply clone realization, replay, or portability.

## Requirement: thresholded architectural recommendation
Reports SHALL emit a scoped `retain-current`, `optimize-in-place`, or `evaluate-shared-component` recommendation under predeclared thresholds; `evaluate-shared-component` SHALL require repeated product-neutral limits across multiple credible consumers rather than a single fixture.
