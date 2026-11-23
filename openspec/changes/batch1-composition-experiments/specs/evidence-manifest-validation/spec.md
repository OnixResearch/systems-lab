# Requirement Spec: Versioned Experiment Manifests and Evidence Validation (`#7`)

## Requirement: versioned manifest with explicit provenance and no implicit defaults
Manifests (`systems-lab.manifest.v2`) SHALL explicitly bind lab/source revisions, workload, task checker, policy parameters, effective limits, adapter/backend/model/hardware identities, preparation, measurement instruments, clock basis, and `evidence_class`. Publication completeness, task success, replay qualification, and statistical replication SHALL remain separate fields.

## Requirement: artifact integrity, completeness, and anti-leak validation
Manifest validation SHALL verify SHA-256 digests of all bound artifacts and the `COMPLETE` marker, rejecting missing, crossed, modified, or unsupported records, as well as secrets, raw credentials, unbounded logs, or host `/home/` path leaks. Incomplete publication SHALL be distinguished from a complete publication containing failed tasks.

## Requirement: cohort compatibility and non-overlapping cost validation
Comparative validation SHALL reject mismatched workload, checker, model envelope, budget, or preparation UNLESS listed in `declared_experimental_factors`. Measured, derived, and unknown cost/time values SHALL remain distinct without double-counting a shared deployment allocation, and unsuccessful/cleanup costs SHALL be retained.

## Requirement: deterministic synthetic re-evaluation and controlled adapter validation
The validator SHALL demonstrate deterministic re-evaluation of one synthetic record and structural/integrity validation of one controlled adapter record while keeping external replay and physical repeatability as separate evidence gates.

## Requirement: optional domain-separated memory-integrity (ECC) evidence
Physical hardware cohorts MAY include optional provenance-bearing memory-integrity records with bounded non-secret platform/firmware/kernel/driver identities, separate `capability`, `reported_enabled_mode`, and `observation_availability` states (never one boolean `ecc=true`), bounded pre/post corrected/uncorrected error observations with reset/wrap/reboot/missing-data handling, and strict `HostMemory` versus `DeviceMemory` domain separation. Fixture tests SHALL cover capable-but-not-established-enabled, enabled-but-never-observed-correction, absent counters, changed/reset counters, and explicitly reported error while preserving affected runs and complete outcome populations.
