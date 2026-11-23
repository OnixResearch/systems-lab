# Requirement Spec: Live Assertions vs Explicit Registry Subscriptions (`#15`)

## Requirement: matched two-producer observation comparison with exact identity
The comparison SHALL evaluate an explicit registry subscription baseline and a Syndicate-style owner-bound live assertion arm (`9fc4d543` reference) across two producers, bounded observers, and one coordination service under the same workload, patterns, and failure-detection settings while keeping task selection, reservation rules, and execution authority fixed. Every observation SHALL preserve `source_owner`, `source_incarnation`, `view_generation`, `sequence`, and owned `assertion_id` (never substituting display names or equal payloads for identity).

### Scenario: snapshot-to-delta gap, multi-owner lifecycle, and restart safety
A snapshot/update sequence gap SHALL report `IncompleteView` rather than false `ConfirmedAbsent`, keeping `ConfirmedAbsent`, `IncompleteView`, and `UnknownFreshness` distinct. Identical facts supported by multiple owners SHALL satisfy first-presence/final-absence while preserving distinct provenance. A delayed predecessor withdrawal arriving after a successor incarnation publishes SHALL NOT erase the successor, and protocol-invalid wire order or duplicate handles SHALL produce an explicit refusal.

### Scenario: authority boundary and static upstream gap qualification
Observation disappearance SHALL distinguish `ExplicitWithdrawal`, `DetectedDisconnect`, and `UnknownRemoteLiveness`, and SHALL NEVER establish physical termination, capacity release, or safe retry. Negative controls where stale presence would authorize a new attempt, erase durable work, or release a successor's allocation SHALL be rejected. The static `RelayEntity::sync` `todo!()` gap in pinned Syndicate/rs `9fc4d543` SHALL be recorded explicitly as `Unsupported`.
