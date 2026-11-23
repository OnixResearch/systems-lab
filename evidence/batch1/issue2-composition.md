# Issue #2: Bounded Owner Composition, Multi-Harness & Drift Preflight Report

- **Fixture evidence class**: `bounded_contract_harness`
- **Live composition status**: `unavailable_external_runtime` (deterministic contract conformance only)
- **Shared model residency**: counted ONCE (`16384 MiB` + `2048 MiB` + `2048 MiB` = `20480 MiB`)
- **No-model & hosted-API controls**: `gpu_reservation_mib: null`, `physical_placement: unknown`

## Read-only projection vs authoritative owner outcomes

| Case | Projection ready | Authoritative outcome | Silent substitution |
| --- | --- | --- | --- |
| `lost-race-two-workers-one-slot` | true | `denied_lost_race` | false |
| `stale-readiness-observation` | true | `denied_stale_observation` | false |
| `deployment-generation-replacement` | true | `denied_generation_replacement` | false |
| `unknown-after-effect-reconciled` | true | `unknown_after_effect` | false |

## Lockstep cross-repository cohort drift preflight (read-only)

| Owner repo | Status | Revisions mutated | Detail |
| --- | --- | --- | --- |
| `OnixResearch/kiln` | `aligned` | false | pins match manifest; matching pins do not prove interface compatibility |
| `OnixResearch/lattice-manifest-drift-ctrl` | `manifest_lockfile_mismatch` | false | manifest pin (new-rev-without-lock-update) diverges from lockfile revision (c6da59566a896f432f8c3a8f419033364e376cf2); owner review required, choosing latest is not a repair |
| `brittonr/aspen-digest-drift-ctrl` | `artifact_digest_mismatch` | false | source revision matches (7c854d24d143ce788458e73e38500cfd31153896) but supplied artifact digest (ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) != declared (cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc) |
| `OnixResearch/inference-lab-missing-ctrl` | `missing_evidence` | false | checkout and artifact evidence absent; left explicit without repair |
