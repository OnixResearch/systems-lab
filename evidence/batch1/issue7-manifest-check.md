# Issue #7: Versioned Manifest & Evidence Validation Report

- **Evidence class**: `bounded_contract_harness` (local validation; no physical hardware or EDAC host probed)
- **Manifest schema**: `systems-lab.manifest.v2`
- **Synthetic re-evaluation**: `shared-serving-v1` digest matched (`deterministic_rerun_only`)
- **Authority**: A valid record does not grant execution, reservation, deletion, promotion, or release authority.

## Gate checks

| Check | Observed |
| --- | --- |
| Controlled adapter record integrity | true |
| Undeclared cohort mismatch rejected | true |
| Declared experimental factor allowed | true |
| Tampered artifact SHA-256 rejected | true |
| Incomplete publication distinguished | true |
| Secret & host home-path leak rejected | true |

## Domain-separated memory-integrity (ECC) fixtures

| Case | Domain | Capability | Enabled mode | Availability | Retained |
| --- | --- | --- | --- | --- | --- |
| `capable-but-not-established-enabled` | `host_memory` | `capable` | `not_established` | `absent` | true |
| `enabled-but-never-observed-correction` | `host_memory` | `capable` | `enabled` | `available` | true |
| `absent-counters` | `host_memory` | `unknown` | `unknown` | `absent` | true |
| `changed-or-reset-counters` | `host_memory` | `capable` | `enabled` | `available` | true |
| `explicitly-reported-error` | `host_memory` | `capable` | `enabled` | `available` | true |
| `device-memory-separate-from-host` | `device_memory` | `unknown` | `unknown` | `unsupported` | true |
