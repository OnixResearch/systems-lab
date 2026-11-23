# Requirement Spec: Admission, Campaign Fairness, Stale Observations, and Heterogeneous Dispatch (`#4`)

## Requirement: matched-budget workload families and explicit fairness units
Workload families (`unequal-demand`, `heterogeneous-duration`, `staggered-arrivals`, `burst-overload`) SHALL hold offered demand, service capacity, and aggregate time/attempt/cost budgets constant across arms. `task-count-round-robin`, `service-time-fairness`, and `owner-weighted-reference` SHALL declare their fairness unit explicitly and report per-campaign accepted outcomes, wait distributions, starvation/expiry, and aggregate completion.

## Requirement: stale observations and reservation debit integrity
Injected stale, missing, or out-of-order capacity observations and two-caller slot races SHALL preserve `Unknown` state and revalidate with the authoritative owner before effects.

### Scenario: parent/child reservation debits
Given duplicate receipts, extra child identities, and retries under a parent budget, none SHALL create extra quota or double-charge reservations. Ready work, worker occupancy, serving queue, and physical reservations SHALL remain distinct under shared global bounds.

## Requirement: heterogeneous capacity-normalized, PAIR, and conditional Dynamo reference arms
An equal-capacity positive control and a heterogeneous pool (unequal declared KV token envelopes and distinct service-time curves) with heterogeneous request lengths SHALL compare `round-robin`, `least-requests`, `capacity-normalized` (`(in_flight + 1) / capacity` with explicit missing-capacity fallback to pool-wide `least-requests`), separately named `length-aware-capacity-normalized`, source-pinned `pair-reference` (labeled `reference-policy-fixture`, never treated as an authoritative memory reservation), and conditional `dynamo-kv-affinity` (distinguishing event-backed cache knowledge from predicted reuse, retaining bounded load-escape, and keeping prefill/decode disaggregation deferred/unsupported without RDMA qualification).

### Scenario: strict version eligibility and non-filtering of valid unsuccessful trajectories
An endpoint with wrong or unknown model/policy/adapter identity SHALL be ineligible regardless of speed. Protocol-valid low-reward or unsuccessful trajectories SHALL remain valid collection data rather than being filtered out.
