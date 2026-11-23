# Systems Lab Batch 1 (`#1`–`#7`) Bounded Contract Evidence

All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = "forbid"`).

- **Local execution class**: `bounded_contract_harness` / `synthetic_ticks`
- **External live runtimes**: `unavailable_external_runtime` (Spark NixOS, live Kiln/Lattice/Molten daemons, ChaosControl KVM host, Molten physical storage host, and Linux EDAC host hardware are not attached in this workspace and are kept strictly separate from contract evidence)
- **Wall-clock throughput**: `unsupported` (logical ticks never convert to `tasks/second`)
- **Authority**: A valid record grants no execution, reservation, deletion, promotion, or release authority.

## Retained artifacts

| Issue | JSON artifact | Markdown summary | Scope |
| --- | --- | --- | --- |
| `#1` | `issue1-serving-fixture.json` | `issue1-serving-fixture.md` | Controlled two-client serving adapter, paired cold/warm trials, delayed readiness, full queue, stale generation, cleanup failure, transfer-free load escape |
| `#2` | `issue2-composition.json` | `issue2-composition.md` | Kiln/Lattice/Molten identity joins, single-counted residency, no-model/hosted controls, projection vs authoritative races, multi-harness contract, Lockstep drift preflight |
| `#3` | `issue3-throughput.json` | `issue3-throughput.md` | Independent whole-task acceptance, deduplication, `Unknown` cost coverage, zero-accepted handling, multi-request agent trace replay complete-job metrics |
| `#4` | `issue4-fairness.json` | `issue4-fairness.md` | Matched-budget fairness families, reservation debit ledger, equal-capacity control, heterogeneous PR #30 / length-aware / PAIR / conditional Dynamo reference arms |
| `#5` | `issue5-recovery.json` | `issue5-recovery.md` | ChaosControl single-step profile gate, intended vs observed fault reconciliation, Propolis cold-restart/restore/blocked-handoff, Secure Exclaves & revocation/checkpoint cohorts |
| `#6` | `issue6-storage.json` | `issue6-storage.md` | Molten benchmark rail receipts across logical & opaque cohorts, `Unknown` host instrumentation, protected-object deletion rejection, `retain-current` threshold decision |
| `#7` | `issue7-manifest-check.json` | `issue7-manifest-check.md` | `systems-lab.manifest.v2`, synthetic re-evaluation, SHA-256 tamper/incomplete/leak checks, cohort compatibility, domain-separated ECC fixtures |
