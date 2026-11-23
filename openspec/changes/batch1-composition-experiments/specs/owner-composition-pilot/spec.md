# Requirement Spec: Owner Composition Pilot (`#2`)

## Requirement: exact identity joins and single-counted residency
Composition records SHALL pin producer/consumer schema and source revisions and join `(task, workflow, work, attempt, fence, worker_incarnation, execution_allocation, service_generation, deployment_generation)` without credentials or raw backend handles. Two CPU workers sharing one model service SHALL keep execution allocations and request usage separate while counting resident deployment allocation once.

### Scenario: no-model and hosted-API controls
Given no-model and hosted-API controls, the record SHALL emit zero fabricated GPU reservations and preserve `Unknown` physical placement where the owner cannot supply it.

## Requirement: read-only projection versus authoritative reservation
A readiness projection SHALL NOT reserve resources or dispatch work.

### Scenario: lost race, stale observation, and generation replacement
Given two workers observing one free slot, a stale projection, or a deployment generation change, authoritative owner outcomes SHALL be compared against projections, retaining `denied`, `waiting`, `failed`, and `unknown-after-effect` outcomes without silently substituting model, executable, backend, or attempt.

## Requirement: bounded multi-harness contract comparison
Harnesses SHALL be compared under the minimum ordered `Start -> Invoke -> Stop` profile with at most one active invocation per runtime. Optional capabilities (`cancellation`, `concurrency`, `streaming`, `live_updates`) SHALL NOT be assumed; missing required capabilities SHALL fail preflight before effects, and mismatched controls SHALL restrict comparison explicitly.

### Scenario: harness failure modes and visibility separation
Given timeout, failed startup, tool/MCP startup failure, resumed-session identity, late completion, incomplete usage, and cleanup failure, unknown usage SHALL stay `Unknown`, `cancellation_requested`, `observed_termination`, and `confirmed_resource_release` SHALL remain distinct, and relay/gateway visibility SHALL remain separate from control enforcement claims.

## Requirement: read-only cross-repository cohort drift preflight
Before executing composition, a read-only preflight SHALL join owner source revisions, resolved Cargo/source identities, toolchains, schema revisions, and artifact digests against the declared manifest without mutating revisions.

### Scenario: drift controls
Given a manifest pin changed without lockfile update, a matching source revision with mismatched artifact digest, or missing checkout/artifact evidence, the preflight SHALL report each exact inconsistency explicitly.
