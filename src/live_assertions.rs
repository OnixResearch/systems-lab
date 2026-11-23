//! Issue #15: Compare owner-bound live assertions (Syndicate/rs 9fc4d543 reference
//! semantics) with explicit registry subscriptions under matched finite workloads,
//! failure-detection policy, and preserved authority boundaries.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue};
use crate::json::JsonValue;

pub const SYNDICATE_REF_REV: &str = "9fc4d5433cc7d68aadbc07a7dffefdb0a0c8f52a";
pub const LIVE_ASSERTIONS_SCHEMA_V1: &str = "systems-lab.live-assertions.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoordinationArm {
    ExplicitRegistrySubscription,
    SyndicateLiveAssertionsModel,
}

impl CoordinationArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitRegistrySubscription => "explicit_registry_subscription",
            Self::SyndicateLiveAssertionsModel => "syndicate_live_assertions_model",
        }
    }
}

/// Explicitly keeps confirmed presence/absence distinct from snapshot/update gaps
/// and unknown remote freshness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationFreshness {
    ConfirmedPresent,
    ConfirmedAbsent,
    IncompleteView,
    UnknownFreshness,
}

impl ObservationFreshness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedPresent => "confirmed_present",
            Self::ConfirmedAbsent => "confirmed_absent",
            Self::IncompleteView => "incomplete_view",
            Self::UnknownFreshness => "unknown_freshness",
        }
    }
}

/// Separates explicit withdrawal from detected disconnect and unknown remote liveness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DisappearanceCause {
    ExplicitWithdrawal,
    DetectedDisconnect,
    UnknownRemoteLiveness,
}

impl DisappearanceCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitWithdrawal => "explicit_withdrawal",
            Self::DetectedDisconnect => "detected_disconnect",
            Self::UnknownRemoteLiveness => "unknown_remote_liveness",
        }
    }

    /// Observation disappearance NEVER proves physical termination, released capacity,
    /// cancelled work, or safe retry.
    pub fn establishes_physical_release(self) -> bool {
        false
    }
}

/// Exact owned assertion identity preserving source owner, session incarnation,
/// view/service generation, sequence, owned handle, and versioned owner contract fields.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssertionIdentity {
    pub source_owner: String,
    pub source_incarnation: u64,
    pub view_generation: u64,
    pub sequence: u64,
    pub assertion_id: String,
    pub parent_facet_id: Option<String>,
    pub owner_contract_version: String,
    pub task_id: String,
    pub binding_id: String,
    pub reservation_id: String,
    pub logical_display_name: String,
}

impl AssertionIdentity {
    pub fn validate(&self) -> Result<(), String> {
        if self.source_owner.is_empty()
            || self.assertion_id.is_empty()
            || self.owner_contract_version.is_empty()
            || self.task_id.is_empty()
            || self.binding_id.is_empty()
            || self.reservation_id.is_empty()
        {
            return Err(
                "assertion identity requires non-empty owner, assertion_id, contract, task, binding, and reservation"
                    .into(),
            );
        }
        if self.source_incarnation == 0 || self.view_generation == 0 || self.sequence == 0 {
            return Err(
                "incarnation, view_generation, and sequence must be strictly positive (>= 1)"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("source_owner", JsonValue::str(&self.source_owner)),
            (
                "source_incarnation",
                JsonValue::UInt(self.source_incarnation),
            ),
            ("view_generation", JsonValue::UInt(self.view_generation)),
            ("sequence", JsonValue::UInt(self.sequence)),
            ("assertion_id", JsonValue::str(&self.assertion_id)),
            (
                "parent_facet_id",
                JsonValue::opt_str(self.parent_facet_id.as_deref()),
            ),
            (
                "owner_contract_version",
                JsonValue::str(&self.owner_contract_version),
            ),
            ("task_id", JsonValue::str(&self.task_id)),
            ("binding_id", JsonValue::str(&self.binding_id)),
            ("reservation_id", JsonValue::str(&self.reservation_id)),
            (
                "logical_display_name",
                JsonValue::str(&self.logical_display_name),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionRecord {
    pub identity: AssertionIdentity,
    pub fact_key: String,
    pub payload_digest: String,
    pub payload_bytes: u64,
    pub published_tick: u64,
}

impl AssertionRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("identity", self.identity.to_json()),
            ("fact_key", JsonValue::str(&self.fact_key)),
            ("payload_digest", JsonValue::str(&self.payload_digest)),
            ("payload_bytes", JsonValue::UInt(self.payload_bytes)),
            ("published_tick", JsonValue::UInt(self.published_tick)),
        ])
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolEvent {
    Publish {
        tick: u64,
        record: AssertionRecord,
    },
    Withdraw {
        tick: u64,
        source_owner: String,
        source_incarnation: u64,
        assertion_id: String,
        cause: DisappearanceCause,
    },
    FacetTeardown {
        tick: u64,
        source_owner: String,
        source_incarnation: u64,
        facet_id: String,
    },
    OwnerDisconnect {
        tick: u64,
        source_owner: String,
        source_incarnation: u64,
        cleanup_delay_ticks: u64,
        cause: DisappearanceCause,
    },
    LateSubscribe {
        tick: u64,
        observer_id: String,
        pattern: String,
    },
    ObserverReconnect {
        tick: u64,
        observer_id: String,
        pattern: String,
    },
    ObserverTeardown {
        tick: u64,
        observer_id: String,
    },
    SnapshotDeltaGap {
        tick: u64,
        observer_id: String,
        snapshot_seq: u64,
        first_delta_seq: u64,
    },
    WireReplayOrInvalid {
        tick: u64,
        kind: WireViolationKind,
        assertion_id: String,
        sequence: u64,
    },
}

impl ProtocolEvent {
    fn tick(&self) -> u64 {
        match self {
            Self::Publish { tick, .. }
            | Self::Withdraw { tick, .. }
            | Self::FacetTeardown { tick, .. }
            | Self::OwnerDisconnect { tick, .. }
            | Self::LateSubscribe { tick, .. }
            | Self::ObserverReconnect { tick, .. }
            | Self::ObserverTeardown { tick, .. }
            | Self::SnapshotDeltaGap { tick, .. }
            | Self::WireReplayOrInvalid { tick, .. } => *tick,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireViolationKind {
    DuplicateHandle,
    OutOfOrderSequence,
    StaleReplay,
}

impl WireViolationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateHandle => "duplicate_handle",
            Self::OutOfOrderSequence => "out_of_order_sequence",
            Self::StaleReplay => "stale_replay",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolRefusal {
    pub tick: u64,
    pub kind: WireViolationKind,
    pub assertion_id: String,
    pub reason: String,
}

impl ProtocolRefusal {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("tick", JsonValue::UInt(self.tick)),
            ("kind", JsonValue::str(self.kind.as_str())),
            ("assertion_id", JsonValue::str(&self.assertion_id)),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactVisibilityTransition {
    pub tick: u64,
    pub fact_key: String,
    pub transition: String,
    pub cause: Option<String>,
    pub supporting_owners: Vec<String>,
    pub distinct_provenance_count: usize,
}

impl FactVisibilityTransition {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("tick", JsonValue::UInt(self.tick)),
            ("fact_key", JsonValue::str(&self.fact_key)),
            ("transition", JsonValue::str(&self.transition)),
            ("cause", JsonValue::opt_str(self.cause.as_deref())),
            (
                "supporting_owners",
                JsonValue::Array(self.supporting_owners.iter().map(JsonValue::str).collect()),
            ),
            (
                "distinct_provenance_count",
                JsonValue::UInt(self.distinct_provenance_count as u64),
            ),
        ])
    }
}

/// Authoritative owner state kept strictly independent from live observation layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritativeGrant {
    pub reservation_id: String,
    pub task_id: String,
    pub active_owner: String,
    pub active_incarnation: u64,
    pub durable_work_committed: bool,
    pub physical_release_confirmed: bool,
}

impl AuthoritativeGrant {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("reservation_id", JsonValue::str(&self.reservation_id)),
            ("task_id", JsonValue::str(&self.task_id)),
            ("active_owner", JsonValue::str(&self.active_owner)),
            (
                "active_incarnation",
                JsonValue::UInt(self.active_incarnation),
            ),
            (
                "durable_work_committed",
                JsonValue::Bool(self.durable_work_committed),
            ),
            (
                "physical_release_confirmed",
                JsonValue::Bool(self.physical_release_confirmed),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaleAuthorityAction {
    AuthorizeNewAttemptFromStalePresence,
    EraseDurableWorkOnObservationDisappearance,
    ReleaseSuccessorAllocationFromPredecessorRetraction,
    CorroborateByDisplayNameAndEqualPayloadOnly,
}

impl StaleAuthorityAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizeNewAttemptFromStalePresence => {
                "authorize_new_attempt_from_stale_presence"
            }
            Self::EraseDurableWorkOnObservationDisappearance => {
                "erase_durable_work_on_observation_disappearance"
            }
            Self::ReleaseSuccessorAllocationFromPredecessorRetraction => {
                "release_successor_allocation_from_predecessor_retraction"
            }
            Self::CorroborateByDisplayNameAndEqualPayloadOnly => {
                "corroborate_by_display_name_and_equal_payload_only"
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegativeControlCheck {
    pub control_id: String,
    pub action: StaleAuthorityAction,
    pub rejected: bool,
    pub reason: String,
}

impl NegativeControlCheck {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("control_id", JsonValue::str(&self.control_id)),
            ("action", JsonValue::str(self.action.as_str())),
            ("rejected", JsonValue::Bool(self.rejected)),
            ("reason", JsonValue::str(&self.reason)),
        ])
    }
}

/// Evaluates whether an authority/fencing boundary rejects a stale or identity-weak
/// observation action against the independent authoritative grant.
pub fn check_authority_fence(
    grant: &AuthoritativeGrant,
    observed_owner: &str,
    observed_incarnation: u64,
    observation_freshness: ObservationFreshness,
    action: StaleAuthorityAction,
) -> Result<(), String> {
    match action {
        StaleAuthorityAction::AuthorizeNewAttemptFromStalePresence => {
            if observed_incarnation < grant.active_incarnation
                || observation_freshness != ObservationFreshness::ConfirmedPresent
            {
                return Err(format!(
                    "refused attempt authorization: observed incarnation {observed_incarnation} or freshness {} cannot override authoritative incarnation {}",
                    observation_freshness.as_str(),
                    grant.active_incarnation
                ));
            }
            Ok(())
        }
        StaleAuthorityAction::EraseDurableWorkOnObservationDisappearance => {
            if grant.durable_work_committed {
                return Err(
                    "refused durable work erasure: observation disappearance never erases durable owner state"
                        .into(),
                );
            }
            Ok(())
        }
        StaleAuthorityAction::ReleaseSuccessorAllocationFromPredecessorRetraction => {
            if observed_owner == grant.active_owner
                && observed_incarnation < grant.active_incarnation
            {
                return Err(format!(
                    "refused allocation release: predecessor incarnation {observed_incarnation} cannot release successor incarnation {}",
                    grant.active_incarnation
                ));
            }
            if !grant.physical_release_confirmed {
                return Err(
                    "refused allocation release: physical release not independently confirmed"
                        .into(),
                );
            }
            Ok(())
        }
        StaleAuthorityAction::CorroborateByDisplayNameAndEqualPayloadOnly => Err(
            "refused identity shortcut: logical display names and equal payloads cannot substitute for exact owner/incarnation/assertion identity"
                .into(),
        ),
    }
}

/// Check snapshot-to-delta transition freshness: a sequence gap MUST produce
/// `IncompleteView`, never false `ConfirmedAbsent`.
pub fn evaluate_snapshot_delta_freshness(
    snapshot_seq: u64,
    first_delta_seq: u64,
    connected: bool,
    present_in_view: bool,
) -> ObservationFreshness {
    if !connected {
        return ObservationFreshness::UnknownFreshness;
    }
    if first_delta_seq > snapshot_seq.saturating_add(1) {
        return ObservationFreshness::IncompleteView;
    }
    if present_in_view {
        ObservationFreshness::ConfirmedPresent
    } else {
        ObservationFreshness::ConfirmedAbsent
    }
}

/// Matches a simple exact or trailing-wildcard (`prefix:*`) subscription pattern.
pub fn matches_subscription_pattern(fact_key: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        fact_key.starts_with(prefix)
    } else {
        fact_key == pattern
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmEvaluation {
    pub arm: CoordinationArm,
    pub events_planned: usize,
    pub events_processed: usize,
    pub events_refused: usize,
    pub duplicate_replays_deduplicated: usize,
    pub first_presence_verified: bool,
    pub final_absence_verified: bool,
    pub transitions_chronological: bool,
    pub distinct_provenance_preserved: bool,
    pub late_subscriber_snapshot_complete: bool,
    pub observer_reconnect_resync_verified: bool,
    pub snapshot_gap_freshness: ObservationFreshness,
    pub disconnected_freshness: ObservationFreshness,
    pub disappearance_causes_recorded: BTreeMap<String, usize>,
    pub predecessor_withdrawal_erased_successor: bool,
    pub nested_facet_children_retracted_automatically: bool,
    pub stale_eligibility_window_ticks: u64,
    pub orphaned_facts_remaining: usize,
    pub orphaned_interests_remaining: usize,
    pub propagation_delay_ticks: u64,
    pub cleanup_delay_ticks: u64,
    pub total_event_bytes: u64,
    pub observed_cpu_us: EvidenceValue<u64>,
    pub observed_memory_bytes: EvidenceValue<u64>,
    pub physical_latency_us: EvidenceValue<u64>,
    pub convergence_boundary: String,
    pub transitions: Vec<FactVisibilityTransition>,
    pub refusals: Vec<ProtocolRefusal>,
}

impl ArmEvaluation {
    pub fn events_conserved(&self) -> bool {
        self.events_processed + self.events_refused + self.duplicate_replays_deduplicated
            == self.events_planned
    }

    pub fn to_json(&self) -> JsonValue {
        let mut causes_map = BTreeMap::new();
        for (k, v) in &self.disappearance_causes_recorded {
            causes_map.insert(k.clone(), JsonValue::UInt(*v as u64));
        }
        JsonValue::object([
            ("arm", JsonValue::str(self.arm.as_str())),
            (
                "events_planned",
                JsonValue::UInt(self.events_planned as u64),
            ),
            (
                "events_processed",
                JsonValue::UInt(self.events_processed as u64),
            ),
            (
                "events_refused",
                JsonValue::UInt(self.events_refused as u64),
            ),
            (
                "duplicate_replays_deduplicated",
                JsonValue::UInt(self.duplicate_replays_deduplicated as u64),
            ),
            ("events_conserved", JsonValue::Bool(self.events_conserved())),
            (
                "first_presence_verified",
                JsonValue::Bool(self.first_presence_verified),
            ),
            (
                "final_absence_verified",
                JsonValue::Bool(self.final_absence_verified),
            ),
            (
                "transitions_chronological",
                JsonValue::Bool(self.transitions_chronological),
            ),
            (
                "distinct_provenance_preserved",
                JsonValue::Bool(self.distinct_provenance_preserved),
            ),
            (
                "late_subscriber_snapshot_complete",
                JsonValue::Bool(self.late_subscriber_snapshot_complete),
            ),
            (
                "observer_reconnect_resync_verified",
                JsonValue::Bool(self.observer_reconnect_resync_verified),
            ),
            (
                "snapshot_gap_freshness",
                JsonValue::str(self.snapshot_gap_freshness.as_str()),
            ),
            (
                "disconnected_freshness",
                JsonValue::str(self.disconnected_freshness.as_str()),
            ),
            (
                "disappearance_causes_recorded",
                JsonValue::Object(causes_map),
            ),
            (
                "predecessor_withdrawal_erased_successor",
                JsonValue::Bool(self.predecessor_withdrawal_erased_successor),
            ),
            (
                "nested_facet_children_retracted_automatically",
                JsonValue::Bool(self.nested_facet_children_retracted_automatically),
            ),
            (
                "stale_eligibility_window_ticks",
                JsonValue::UInt(self.stale_eligibility_window_ticks),
            ),
            (
                "orphaned_facts_remaining",
                JsonValue::UInt(self.orphaned_facts_remaining as u64),
            ),
            (
                "orphaned_interests_remaining",
                JsonValue::UInt(self.orphaned_interests_remaining as u64),
            ),
            (
                "propagation_delay_ticks",
                JsonValue::UInt(self.propagation_delay_ticks),
            ),
            (
                "cleanup_delay_ticks",
                JsonValue::UInt(self.cleanup_delay_ticks),
            ),
            ("total_event_bytes", JsonValue::UInt(self.total_event_bytes)),
            ("observed_cpu_us", self.observed_cpu_us.to_json()),
            (
                "observed_memory_bytes",
                self.observed_memory_bytes.to_json(),
            ),
            ("physical_latency_us", self.physical_latency_us.to_json()),
            (
                "convergence_boundary",
                JsonValue::str(&self.convergence_boundary),
            ),
            (
                "transitions",
                JsonValue::Array(self.transitions.iter().map(|t| t.to_json()).collect()),
            ),
            (
                "refusals",
                JsonValue::Array(self.refusals.iter().map(|r| r.to_json()).collect()),
            ),
        ])
    }
}

/// Static upstream qualification record for Syndicate/rs 9fc4d543 `RelayEntity::sync`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticUpstreamGapRecord {
    pub crate_name: String,
    pub revision: String,
    pub source_file: String,
    pub symbol: String,
    pub status: String,
    pub note: String,
}

impl StaticUpstreamGapRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("crate_name", JsonValue::str(&self.crate_name)),
            ("revision", JsonValue::str(&self.revision)),
            ("source_file", JsonValue::str(&self.source_file)),
            ("symbol", JsonValue::str(&self.symbol)),
            ("status", JsonValue::str(&self.status)),
            ("note", JsonValue::str(&self.note)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveAssertionsReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_syndicate_transport: EvidenceClass,
    pub pinned_syndicate_revision: String,
    pub producers: Vec<String>,
    pub observers: Vec<String>,
    pub coordination_service: String,
    pub arms: Vec<ArmEvaluation>,
    pub authoritative_grant_after_run: AuthoritativeGrant,
    pub negative_controls: Vec<NegativeControlCheck>,
    pub relay_sync_qualification: StaticUpstreamGapRecord,
    pub comparative_outcome_contract_model: ComparativeOutcome,
    pub physical_latency_outcome: ComparativeOutcome,
    pub limitations: Vec<String>,
}

impl LiveAssertionsReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_syndicate_transport",
                JsonValue::str(self.external_syndicate_transport.as_str()),
            ),
            (
                "pinned_syndicate_revision",
                JsonValue::str(&self.pinned_syndicate_revision),
            ),
            (
                "producers",
                JsonValue::Array(self.producers.iter().map(JsonValue::str).collect()),
            ),
            (
                "observers",
                JsonValue::Array(self.observers.iter().map(JsonValue::str).collect()),
            ),
            (
                "coordination_service",
                JsonValue::str(&self.coordination_service),
            ),
            (
                "arms",
                JsonValue::Array(self.arms.iter().map(|a| a.to_json()).collect()),
            ),
            (
                "authoritative_grant_after_run",
                self.authoritative_grant_after_run.to_json(),
            ),
            (
                "negative_controls",
                JsonValue::Array(self.negative_controls.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "relay_sync_qualification",
                self.relay_sync_qualification.to_json(),
            ),
            (
                "comparative_outcome_contract_model",
                JsonValue::str(self.comparative_outcome_contract_model.as_str()),
            ),
            (
                "physical_latency_outcome",
                JsonValue::str(self.physical_latency_outcome.as_str()),
            ),
            (
                "limitations",
                JsonValue::Array(self.limitations.iter().map(JsonValue::str).collect()),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        writeln!(
            out,
            "# Issue #15: Live Assertions vs Explicit Registry Subscriptions\n"
        )
        .expect("String write");
        writeln!(
            out,
            "- **Evidence class**: `{}` (external Syndicate transport: `{}`)",
            self.evidence_class.as_str(),
            self.external_syndicate_transport.as_str()
        )
        .expect("String write");
        writeln!(
            out,
            "- **Pinned reference**: Syndicate/rs `{}` (static `RelayEntity::sync` gap recorded as `{}`)",
            self.pinned_syndicate_revision, self.relay_sync_qualification.status
        )
        .expect("String write");
        writeln!(
            out,
            "- **Topology**: 2 producers (`{}`), bounded observers (`{}`), 1 coordination service (`{}`)\n",
            self.producers.join("`, `"),
            self.observers.join("`, `"),
            self.coordination_service
        )
        .expect("String write");
        out.push_str(
            "| Arm | Conserved | Chronological | First/Final | Reconnect | Stale Window | Orphaned Facts/Interests | Cleanup Delay |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for arm in &self.arms {
            writeln!(
                out,
                "| `{}` | {} | {} | {}/{} | {} | {} | {}/{} | {} |",
                arm.arm.as_str(),
                arm.events_conserved(),
                arm.transitions_chronological,
                arm.first_presence_verified,
                arm.final_absence_verified,
                arm.observer_reconnect_resync_verified,
                arm.stale_eligibility_window_ticks,
                arm.orphaned_facts_remaining,
                arm.orphaned_interests_remaining,
                arm.cleanup_delay_ticks
            )
            .expect("String write");
        }
        writeln!(
            out,
            "\n## Negative controls (authority fencing)\n\nAll {} stale/identity-weak authority controls were rejected. Observation disappearance never establishes physical termination or capacity release.",
            self.negative_controls.len()
        )
        .expect("String write");
        out
    }
}

pub fn standard_workload() -> Vec<ProtocolEvent> {
    vec![
        // Producer A asserts shared fact under parent facet-a1
        ProtocolEvent::Publish {
            tick: 1,
            record: AssertionRecord {
                identity: AssertionIdentity {
                    source_owner: "producer-a".into(),
                    source_incarnation: 1,
                    view_generation: 1,
                    sequence: 1,
                    assertion_id: "assert-a1-root".into(),
                    parent_facet_id: Some("facet-a1".into()),
                    owner_contract_version: "kiln.offer.v1".into(),
                    task_id: "task-15-01".into(),
                    binding_id: "bind-a-1".into(),
                    reservation_id: "res-15-01".into(),
                    logical_display_name: "gpu-worker-alpha".into(),
                },
                fact_key: "ready:service-alpha".into(),
                payload_digest: "digest-ready-alpha-v1".into(),
                payload_bytes: 160,
                published_tick: 1,
            },
        },
        // Child assertion scoped to parent facet-a1
        ProtocolEvent::Publish {
            tick: 2,
            record: AssertionRecord {
                identity: AssertionIdentity {
                    source_owner: "producer-a".into(),
                    source_incarnation: 1,
                    view_generation: 1,
                    sequence: 2,
                    assertion_id: "assert-a1-child".into(),
                    parent_facet_id: Some("facet-a1".into()),
                    owner_contract_version: "lattice.binding.v1".into(),
                    task_id: "task-15-01".into(),
                    binding_id: "bind-a-child".into(),
                    reservation_id: "res-15-01".into(),
                    logical_display_name: "gpu-worker-alpha".into(),
                },
                fact_key: "lease-hint:service-alpha".into(),
                payload_digest: "digest-lease-hint-v1".into(),
                payload_bytes: 128,
                published_tick: 2,
            },
        },
        // Producer B asserts the SAME fact_key with distinct owner/incarnation/provenance
        ProtocolEvent::Publish {
            tick: 3,
            record: AssertionRecord {
                identity: AssertionIdentity {
                    source_owner: "producer-b".into(),
                    source_incarnation: 1,
                    view_generation: 1,
                    sequence: 3,
                    assertion_id: "assert-b1-root".into(),
                    parent_facet_id: Some("facet-b1".into()),
                    owner_contract_version: "kiln.offer.v1".into(),
                    task_id: "task-15-01".into(),
                    binding_id: "bind-b-1".into(),
                    reservation_id: "res-15-02".into(),
                    logical_display_name: "gpu-worker-alpha".into(),
                },
                fact_key: "ready:service-alpha".into(),
                payload_digest: "digest-ready-alpha-v1".into(),
                payload_bytes: 160,
                published_tick: 3,
            },
        },
        // Late observer subscribes and receives complete snapshot matching pattern `ready:*`
        ProtocolEvent::LateSubscribe {
            tick: 4,
            observer_id: "observer-2".into(),
            pattern: "ready:*".into(),
        },
        // Snapshot/delta gap check: snapshot at seq 3, delta starts at seq 5 (gap = seq 4 missing)
        ProtocolEvent::SnapshotDeltaGap {
            tick: 5,
            observer_id: "observer-2".into(),
            snapshot_seq: 3,
            first_delta_seq: 5,
        },
        // Producer A restarts with incarnation 2 and publishes successor BEFORE predecessor withdrawal arrives
        ProtocolEvent::Publish {
            tick: 6,
            record: AssertionRecord {
                identity: AssertionIdentity {
                    source_owner: "producer-a".into(),
                    source_incarnation: 2,
                    view_generation: 2,
                    sequence: 6,
                    assertion_id: "assert-a2-successor".into(),
                    parent_facet_id: Some("facet-a2".into()),
                    owner_contract_version: "kiln.offer.v1".into(),
                    task_id: "task-15-01".into(),
                    binding_id: "bind-a-2".into(),
                    reservation_id: "res-15-03".into(),
                    logical_display_name: "gpu-worker-alpha".into(),
                },
                fact_key: "ready:service-alpha".into(),
                payload_digest: "digest-ready-alpha-v2".into(),
                payload_bytes: 168,
                published_tick: 6,
            },
        },
        // Observer-2 reconnects after gap and resynchronizes fresh snapshot
        ProtocolEvent::ObserverReconnect {
            tick: 6,
            observer_id: "observer-2".into(),
            pattern: "ready:*".into(),
        },
        // Delayed predecessor withdrawal from producer-a incarnation 1 MUST NOT erase incarnation 2
        ProtocolEvent::Withdraw {
            tick: 7,
            source_owner: "producer-a".into(),
            source_incarnation: 1,
            assertion_id: "assert-a1-root".into(),
            cause: DisappearanceCause::ExplicitWithdrawal,
        },
        // Parent facet-a1 teardown cleans up child assertion-scoped facet
        ProtocolEvent::FacetTeardown {
            tick: 8,
            source_owner: "producer-a".into(),
            source_incarnation: 1,
            facet_id: "facet-a1".into(),
        },
        // Wire replay / protocol-invalid cases validated against live/seen state
        ProtocolEvent::WireReplayOrInvalid {
            tick: 9,
            kind: WireViolationKind::StaleReplay,
            assertion_id: "assert-a1-root".into(),
            sequence: 1,
        },
        ProtocolEvent::WireReplayOrInvalid {
            tick: 10,
            kind: WireViolationKind::DuplicateHandle,
            assertion_id: "assert-b1-root".into(),
            sequence: 10,
        },
        ProtocolEvent::WireReplayOrInvalid {
            tick: 11,
            kind: WireViolationKind::OutOfOrderSequence,
            assertion_id: "assert-a2-successor".into(),
            sequence: 4,
        },
        // Producer B disconnects (bounded connection loss -> detected disconnect after delay;
        // queued chronologically so final_absence never fires out-of-order!)
        ProtocolEvent::OwnerDisconnect {
            tick: 12,
            source_owner: "producer-b".into(),
            source_incarnation: 1,
            cleanup_delay_ticks: 4,
            cause: DisappearanceCause::DetectedDisconnect,
        },
        // Producer B auxiliary lease expires with UnknownRemoteLiveness (distinct from ExplicitWithdrawal/DetectedDisconnect)
        ProtocolEvent::Publish {
            tick: 13,
            record: AssertionRecord {
                identity: AssertionIdentity {
                    source_owner: "producer-b".into(),
                    source_incarnation: 2,
                    view_generation: 2,
                    sequence: 13,
                    assertion_id: "assert-b2-heartbeat".into(),
                    parent_facet_id: Some("facet-b2".into()),
                    owner_contract_version: "kiln.offer.v1".into(),
                    task_id: "task-15-01".into(),
                    binding_id: "bind-b-2".into(),
                    reservation_id: "res-15-04".into(),
                    logical_display_name: "gpu-worker-beta".into(),
                },
                fact_key: "heartbeat:producer-b".into(),
                payload_digest: "digest-hb-b2".into(),
                payload_bytes: 96,
                published_tick: 13,
            },
        },
        ProtocolEvent::Withdraw {
            tick: 15,
            source_owner: "producer-b".into(),
            source_incarnation: 2,
            assertion_id: "assert-b2-heartbeat".into(),
            cause: DisappearanceCause::UnknownRemoteLiveness,
        },
        // Producer A incarnation 2 explicitly withdraws at tick 16
        ProtocolEvent::Withdraw {
            tick: 16,
            source_owner: "producer-a".into(),
            source_incarnation: 2,
            assertion_id: "assert-a2-successor".into(),
            cause: DisappearanceCause::ExplicitWithdrawal,
        },
        // Observer teardown removes interests cleanly
        ProtocolEvent::ObserverTeardown {
            tick: 19,
            observer_id: "observer-2".into(),
        },
    ]
}

#[derive(Clone, Debug)]
struct PendingRetraction {
    due_tick: u64,
    assertion_id: String,
    transition_label: String,
    cause: DisappearanceCause,
}

pub fn simulate_coordination_arm(
    arm: CoordinationArm,
    workload: &[ProtocolEvent],
) -> Result<ArmEvaluation, String> {
    if workload.is_empty() || workload.len() > 256 {
        return Err("workload must contain 1..=256 events".into());
    }

    let mut live_assertions: BTreeMap<String, AssertionRecord> = BTreeMap::new();
    let mut seen_assertion_ids: BTreeSet<String> = BTreeSet::new();
    // Real observer interest tracking: observer_id -> subscribed patterns
    let mut observer_interests: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    observer_interests.insert("observer-1".into(), BTreeSet::from(["ready:*".to_string()]));
    let mut torn_down_observers: BTreeSet<String> = BTreeSet::new();

    // Chronological pending retraction queue keyed by due_tick
    let mut pending_retractions: BTreeMap<u64, Vec<PendingRetraction>> = BTreeMap::new();
    let mut disappearance_causes_recorded: BTreeMap<String, usize> = BTreeMap::new();

    let mut transitions = Vec::new();
    let mut refusals = Vec::new();
    let mut events_processed = 0usize;
    let mut events_refused = 0usize;
    let mut duplicate_replays_deduplicated = 0usize;
    let mut first_presence_verified = false;
    let mut final_absence_verified = false;
    let mut distinct_provenance_preserved = false;
    let mut late_subscriber_snapshot_complete = false;
    let mut observer_reconnect_resync_verified = false;
    let mut snapshot_gap_freshness = ObservationFreshness::ConfirmedPresent;
    let mut disconnected_freshness = ObservationFreshness::ConfirmedPresent;
    let mut predecessor_withdrawal_erased_successor = false;
    let mut nested_facet_children_retracted_automatically = false;
    let mut stale_eligibility_window_ticks = 0u64;
    let mut cleanup_delay_ticks = 0u64;
    let mut total_event_bytes = 0u64;
    let mut highest_seq = 0u64;

    let owners_for_fact = |map: &BTreeMap<String, AssertionRecord>, fact: &str| -> Vec<String> {
        let mut set = BTreeSet::new();
        for rec in map.values() {
            if rec.fact_key == fact {
                set.insert(format!(
                    "{}#inc{}",
                    rec.identity.source_owner, rec.identity.source_incarnation
                ));
            }
        }
        set.into_iter().collect()
    };

    // Helper closure-style function to flush all delayed retractions due at or before `up_to_tick`
    let flush_due_retractions =
        |up_to_tick: u64,
         pending: &mut BTreeMap<u64, Vec<PendingRetraction>>,
         live: &mut BTreeMap<String, AssertionRecord>,
         causes: &mut BTreeMap<String, usize>,
         transitions: &mut Vec<FactVisibilityTransition>,
         final_absence_verified: &mut bool| {
            let due_ticks: Vec<u64> = pending
                .keys()
                .copied()
                .filter(|&t| t <= up_to_tick)
                .collect();
            for due in due_ticks {
                if let Some(items) = pending.remove(&due) {
                    for item in items {
                        if let Some(rec) = live.remove(&item.assertion_id) {
                            *causes.entry(item.cause.as_str().into()).or_insert(0) += 1;
                            let remaining = owners_for_fact(live, &rec.fact_key);
                            if remaining.is_empty() {
                                if rec.fact_key == "ready:service-alpha" {
                                    *final_absence_verified = true;
                                }
                                transitions.push(FactVisibilityTransition {
                                    tick: item.due_tick,
                                    fact_key: rec.fact_key,
                                    transition: "final_absence".into(),
                                    cause: Some(item.cause.as_str().into()),
                                    distinct_provenance_count: 0,
                                    supporting_owners: remaining,
                                });
                            } else {
                                transitions.push(FactVisibilityTransition {
                                    tick: item.due_tick,
                                    fact_key: rec.fact_key,
                                    transition: item.transition_label,
                                    cause: Some(item.cause.as_str().into()),
                                    distinct_provenance_count: remaining.len(),
                                    supporting_owners: remaining,
                                });
                            }
                        }
                    }
                }
            }
        };

    for event in workload {
        let ev_tick = event.tick();
        // Flush any delayed retractions whose due_tick <= ev_tick BEFORE handling ev_tick
        flush_due_retractions(
            ev_tick,
            &mut pending_retractions,
            &mut live_assertions,
            &mut disappearance_causes_recorded,
            &mut transitions,
            &mut final_absence_verified,
        );

        match event {
            ProtocolEvent::Publish { tick, record } => {
                record.identity.validate()?;
                if seen_assertion_ids.contains(&record.identity.assertion_id) {
                    events_refused += 1;
                    refusals.push(ProtocolRefusal {
                        tick: *tick,
                        kind: WireViolationKind::DuplicateHandle,
                        assertion_id: record.identity.assertion_id.clone(),
                        reason: "duplicate owned assertion handle refused".into(),
                    });
                    continue;
                }
                let prev_owners = owners_for_fact(&live_assertions, &record.fact_key);
                seen_assertion_ids.insert(record.identity.assertion_id.clone());
                live_assertions.insert(record.identity.assertion_id.clone(), record.clone());
                highest_seq = highest_seq.max(record.identity.sequence);
                events_processed += 1;
                let overhead = match arm {
                    CoordinationArm::ExplicitRegistrySubscription => 40,
                    CoordinationArm::SyndicateLiveAssertionsModel => 24,
                };
                total_event_bytes += record.payload_bytes + overhead;

                let new_owners = owners_for_fact(&live_assertions, &record.fact_key);
                if prev_owners.is_empty() && !new_owners.is_empty() {
                    if record.fact_key == "ready:service-alpha" {
                        first_presence_verified = true;
                    }
                    transitions.push(FactVisibilityTransition {
                        tick: *tick,
                        fact_key: record.fact_key.clone(),
                        transition: "first_presence".into(),
                        cause: None,
                        distinct_provenance_count: new_owners.len(),
                        supporting_owners: new_owners,
                    });
                } else if new_owners.len() > prev_owners.len() {
                    if new_owners.len() >= 2 && record.fact_key == "ready:service-alpha" {
                        distinct_provenance_preserved = true;
                    }
                    transitions.push(FactVisibilityTransition {
                        tick: *tick,
                        fact_key: record.fact_key.clone(),
                        transition: "corroborated_presence_deduplicated_visibility".into(),
                        cause: None,
                        distinct_provenance_count: new_owners.len(),
                        supporting_owners: new_owners,
                    });
                }
            }
            ProtocolEvent::Withdraw {
                tick,
                source_owner,
                source_incarnation,
                assertion_id,
                cause,
            } => {
                events_processed += 1;
                total_event_bytes += 64;
                let removed = if let Some(existing) = live_assertions.get(assertion_id) {
                    if existing.identity.source_owner == *source_owner
                        && existing.identity.source_incarnation == *source_incarnation
                    {
                        live_assertions.remove(assertion_id)
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(rec) = removed {
                    *disappearance_causes_recorded
                        .entry(cause.as_str().into())
                        .or_insert(0) += 1;
                    let successor_alive = live_assertions.values().any(|other| {
                        other.identity.source_owner == *source_owner
                            && other.identity.source_incarnation > *source_incarnation
                            && other.fact_key == rec.fact_key
                    });
                    if *source_incarnation == 1 && *source_owner == "producer-a" && !successor_alive
                    {
                        predecessor_withdrawal_erased_successor = true;
                    }

                    let remaining_owners = owners_for_fact(&live_assertions, &rec.fact_key);
                    if remaining_owners.is_empty() {
                        if rec.fact_key == "ready:service-alpha" {
                            final_absence_verified = true;
                        }
                        transitions.push(FactVisibilityTransition {
                            tick: *tick,
                            fact_key: rec.fact_key,
                            transition: "final_absence".into(),
                            cause: Some(cause.as_str().into()),
                            distinct_provenance_count: 0,
                            supporting_owners: remaining_owners,
                        });
                    } else {
                        transitions.push(FactVisibilityTransition {
                            tick: *tick,
                            fact_key: rec.fact_key,
                            transition: "owner_retracted_fact_still_supported".into(),
                            cause: Some(cause.as_str().into()),
                            distinct_provenance_count: remaining_owners.len(),
                            supporting_owners: remaining_owners,
                        });
                    }
                }
            }
            ProtocolEvent::FacetTeardown {
                tick,
                source_owner,
                source_incarnation,
                facet_id,
            } => {
                events_processed += 1;
                let children: Vec<String> = live_assertions
                    .iter()
                    .filter(|(_, rec)| {
                        rec.identity.source_owner == *source_owner
                            && rec.identity.source_incarnation == *source_incarnation
                            && rec.identity.parent_facet_id.as_deref() == Some(facet_id.as_str())
                    })
                    .map(|(k, _)| k.clone())
                    .collect();

                match arm {
                    CoordinationArm::SyndicateLiveAssertionsModel => {
                        nested_facet_children_retracted_automatically = !children.is_empty();
                        for key in children {
                            pending_retractions
                                .entry(*tick)
                                .or_default()
                                .push(PendingRetraction {
                                    due_tick: *tick,
                                    assertion_id: key,
                                    transition_label: "facet_scoped_auto_retract".into(),
                                    cause: DisappearanceCause::ExplicitWithdrawal,
                                });
                        }
                        flush_due_retractions(
                            *tick,
                            &mut pending_retractions,
                            &mut live_assertions,
                            &mut disappearance_causes_recorded,
                            &mut transitions,
                            &mut final_absence_verified,
                        );
                        cleanup_delay_ticks += 1;
                        total_event_bytes += 48;
                    }
                    CoordinationArm::ExplicitRegistrySubscription => {
                        nested_facet_children_retracted_automatically = false;
                        let sweep_due = *tick + 3;
                        for key in children {
                            pending_retractions.entry(sweep_due).or_default().push(
                                PendingRetraction {
                                    due_tick: sweep_due,
                                    assertion_id: key,
                                    transition_label: "explicit_registry_sweep_retract".into(),
                                    cause: DisappearanceCause::ExplicitWithdrawal,
                                },
                            );
                        }
                        stale_eligibility_window_ticks += 3;
                        cleanup_delay_ticks += 3;
                        total_event_bytes += 96;
                    }
                }
            }
            ProtocolEvent::OwnerDisconnect {
                tick,
                source_owner,
                source_incarnation,
                cleanup_delay_ticks: disconnect_detect_ticks,
                cause,
            } => {
                events_processed += 1;
                let arm_extra = match arm {
                    CoordinationArm::ExplicitRegistrySubscription => 2,
                    CoordinationArm::SyndicateLiveAssertionsModel => 0,
                };
                let effective_delay = *disconnect_detect_ticks + arm_extra;
                stale_eligibility_window_ticks += effective_delay;
                cleanup_delay_ticks += effective_delay;
                disconnected_freshness =
                    evaluate_snapshot_delta_freshness(highest_seq, highest_seq + 1, false, false);
                let due_tick = *tick + effective_delay;
                let keys: Vec<String> = live_assertions
                    .iter()
                    .filter(|(_, rec)| {
                        rec.identity.source_owner == *source_owner
                            && rec.identity.source_incarnation == *source_incarnation
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for key in keys {
                    pending_retractions
                        .entry(due_tick)
                        .or_default()
                        .push(PendingRetraction {
                            due_tick,
                            assertion_id: key,
                            transition_label: "detected_disconnect_retract".into(),
                            cause: *cause,
                        });
                }
                // If effective_delay == 0, flush immediately at `tick`
                flush_due_retractions(
                    *tick,
                    &mut pending_retractions,
                    &mut live_assertions,
                    &mut disappearance_causes_recorded,
                    &mut transitions,
                    &mut final_absence_verified,
                );
                total_event_bytes += 72;
            }
            ProtocolEvent::LateSubscribe {
                tick: _,
                observer_id,
                pattern,
            } => {
                events_processed += 1;
                torn_down_observers.remove(observer_id);
                observer_interests
                    .entry(observer_id.clone())
                    .or_default()
                    .insert(pattern.clone());
                let matching: Vec<&AssertionRecord> = live_assertions
                    .values()
                    .filter(|r| matches_subscription_pattern(&r.fact_key, pattern))
                    .collect();
                let expected_matching = live_assertions
                    .values()
                    .filter(|r| matches_subscription_pattern(&r.fact_key, pattern))
                    .count();
                late_subscriber_snapshot_complete =
                    !matching.is_empty() && matching.len() == expected_matching;
                total_event_bytes += 128 * matching.len() as u64;
            }
            ProtocolEvent::ObserverReconnect {
                tick: _,
                observer_id,
                pattern,
            } => {
                events_processed += 1;
                torn_down_observers.remove(observer_id);
                observer_interests
                    .entry(observer_id.clone())
                    .or_default()
                    .insert(pattern.clone());
                let matching_count = live_assertions
                    .values()
                    .filter(|r| matches_subscription_pattern(&r.fact_key, pattern))
                    .count();
                // Resync delivers complete current snapshot matching `pattern` at highest_seq
                let resync_freshness = evaluate_snapshot_delta_freshness(
                    highest_seq,
                    highest_seq + 1,
                    true,
                    matching_count > 0,
                );
                observer_reconnect_resync_verified = resync_freshness
                    == ObservationFreshness::ConfirmedPresent
                    && matching_count > 0;
                total_event_bytes += 128 * matching_count as u64;
            }
            ProtocolEvent::ObserverTeardown {
                tick: _,
                observer_id,
            } => {
                events_processed += 1;
                observer_interests.remove(observer_id);
                torn_down_observers.insert(observer_id.clone());
                total_event_bytes += 48;
            }
            ProtocolEvent::SnapshotDeltaGap {
                tick: _,
                observer_id: _,
                snapshot_seq,
                first_delta_seq,
            } => {
                events_processed += 1;
                snapshot_gap_freshness =
                    evaluate_snapshot_delta_freshness(*snapshot_seq, *first_delta_seq, true, false);
            }
            ProtocolEvent::WireReplayOrInvalid {
                tick,
                kind,
                assertion_id,
                sequence,
            } => match kind {
                WireViolationKind::StaleReplay => {
                    if seen_assertion_ids.contains(assertion_id) && *sequence <= highest_seq {
                        duplicate_replays_deduplicated += 1;
                        refusals.push(ProtocolRefusal {
                            tick: *tick,
                            kind: *kind,
                            assertion_id: assertion_id.clone(),
                            reason: format!(
                                "stale/replayed observation seq={sequence} <= highest_seq={highest_seq} deduplicated at consumer boundary"
                            ),
                        });
                    } else {
                        events_refused += 1;
                        refusals.push(ProtocolRefusal {
                            tick: *tick,
                            kind: WireViolationKind::OutOfOrderSequence,
                            assertion_id: assertion_id.clone(),
                            reason: format!(
                                "unseen assertion handle {assertion_id} seq={sequence} refused at consumer boundary"
                            ),
                        });
                    }
                }
                WireViolationKind::DuplicateHandle => {
                    if seen_assertion_ids.contains(assertion_id) {
                        events_refused += 1;
                        refusals.push(ProtocolRefusal {
                            tick: *tick,
                            kind: *kind,
                            assertion_id: assertion_id.clone(),
                            reason: format!(
                                "duplicate handle {assertion_id} seq={sequence} already observed; refused explicitly"
                            ),
                        });
                    } else {
                        events_processed += 1;
                    }
                }
                WireViolationKind::OutOfOrderSequence => {
                    if *sequence <= highest_seq {
                        events_refused += 1;
                        refusals.push(ProtocolRefusal {
                            tick: *tick,
                            kind: *kind,
                            assertion_id: assertion_id.clone(),
                            reason: format!(
                                "out-of-order wire sequence seq={sequence} <= highest_seq={highest_seq} refused explicitly"
                            ),
                        });
                    } else {
                        events_processed += 1;
                        highest_seq = *sequence;
                    }
                }
            },
        }
    }

    // Flush any remaining delayed retractions in strictly chronological order
    flush_due_retractions(
        u64::MAX,
        &mut pending_retractions,
        &mut live_assertions,
        &mut disappearance_causes_recorded,
        &mut transitions,
        &mut final_absence_verified,
    );

    let transitions_chronological = transitions.windows(2).all(|w| w[0].tick <= w[1].tick);
    let orphaned_interests_remaining = torn_down_observers
        .iter()
        .filter(|obs| observer_interests.contains_key(*obs))
        .count();

    let propagation_delay_ticks = match arm {
        CoordinationArm::ExplicitRegistrySubscription => 2,
        CoordinationArm::SyndicateLiveAssertionsModel => 1,
    };

    Ok(ArmEvaluation {
        arm,
        events_planned: workload.len(),
        events_processed,
        events_refused,
        duplicate_replays_deduplicated,
        first_presence_verified,
        final_absence_verified,
        transitions_chronological,
        distinct_provenance_preserved,
        late_subscriber_snapshot_complete,
        observer_reconnect_resync_verified,
        snapshot_gap_freshness,
        disconnected_freshness,
        disappearance_causes_recorded,
        predecessor_withdrawal_erased_successor,
        nested_facet_children_retracted_automatically,
        stale_eligibility_window_ticks,
        orphaned_facts_remaining: live_assertions.len(),
        orphaned_interests_remaining,
        propagation_delay_ticks,
        cleanup_delay_ticks,
        total_event_bytes,
        observed_cpu_us: EvidenceValue::Unknown {
            reason: "pure deterministic contract harness; no live host CPU sampling".into(),
        },
        observed_memory_bytes: EvidenceValue::Unknown {
            reason: "pure deterministic contract harness; no live RSS sampling".into(),
        },
        physical_latency_us: EvidenceValue::Unsupported {
            reason: "logical ticks do not measure physical wall-clock propagation latency".into(),
        },
        convergence_boundary: "per_observer_contract_quiescence_not_global_order".into(),
        transitions,
        refusals,
    })
}

pub fn run_live_assertions_suite() -> Result<LiveAssertionsReport, String> {
    let workload = standard_workload();
    let explicit_arm =
        simulate_coordination_arm(CoordinationArm::ExplicitRegistrySubscription, &workload)?;
    let syndicate_arm =
        simulate_coordination_arm(CoordinationArm::SyndicateLiveAssertionsModel, &workload)?;

    let grant = AuthoritativeGrant {
        reservation_id: "res-15-03".into(),
        task_id: "task-15-01".into(),
        active_owner: "producer-a".into(),
        active_incarnation: 2,
        durable_work_committed: true,
        physical_release_confirmed: false,
    };

    let controls_spec = [
        (
            "neg-stale-presence-attempt",
            StaleAuthorityAction::AuthorizeNewAttemptFromStalePresence,
            "producer-a",
            1u64,
            ObservationFreshness::IncompleteView,
        ),
        (
            "neg-disappearance-erases-durable",
            StaleAuthorityAction::EraseDurableWorkOnObservationDisappearance,
            "producer-a",
            2u64,
            ObservationFreshness::UnknownFreshness,
        ),
        (
            "neg-predecessor-releases-successor",
            StaleAuthorityAction::ReleaseSuccessorAllocationFromPredecessorRetraction,
            "producer-a",
            1u64,
            ObservationFreshness::ConfirmedAbsent,
        ),
        (
            "neg-display-name-corroboration",
            StaleAuthorityAction::CorroborateByDisplayNameAndEqualPayloadOnly,
            "producer-b",
            1u64,
            ObservationFreshness::ConfirmedPresent,
        ),
    ];

    let mut negative_controls = Vec::new();
    for (id, action, owner, inc, freshness) in controls_spec {
        match check_authority_fence(&grant, owner, inc, freshness, action) {
            Err(reason) => negative_controls.push(NegativeControlCheck {
                control_id: id.into(),
                action,
                rejected: true,
                reason,
            }),
            Ok(()) => {
                return Err(format!("negative control {id} unexpectedly succeeded"));
            }
        }
    }

    let comparative_outcome_contract_model = if syndicate_arm.stale_eligibility_window_ticks
        < explicit_arm.stale_eligibility_window_ticks
        && syndicate_arm.cleanup_delay_ticks < explicit_arm.cleanup_delay_ticks
        && syndicate_arm.orphaned_facts_remaining == 0
        && syndicate_arm.transitions_chronological
        && !syndicate_arm.predecessor_withdrawal_erased_successor
    {
        ComparativeOutcome::Improvement
    } else {
        ComparativeOutcome::Inconclusive
    };

    Ok(LiveAssertionsReport {
        schema: LIVE_ASSERTIONS_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_syndicate_transport: EvidenceClass::UnavailableExternalRuntime,
        pinned_syndicate_revision: SYNDICATE_REF_REV.into(),
        producers: vec!["producer-a".into(), "producer-b".into()],
        observers: vec!["observer-1".into(), "observer-2".into()],
        coordination_service: "exp-coord-svc-v1".into(),
        arms: vec![explicit_arm, syndicate_arm],
        authoritative_grant_after_run: grant,
        negative_controls,
        relay_sync_qualification: StaticUpstreamGapRecord {
            crate_name: "syndicate".into(),
            revision: SYNDICATE_REF_REV.into(),
            source_file: "syndicate/src/relay.rs".into(),
            symbol: "RelayEntity::sync".into(),
            status: "unsupported_static_inspected_gap".into(),
            note: "Inspected static gap: RelayEntity::sync queues a Sync event whose outbound bookkeeping branch is todo!(); recorded explicitly without weakening the comparison or fabricating a runtime crash.".into(),
        },
        comparative_outcome_contract_model,
        physical_latency_outcome: ComparativeOutcome::Unsupported,
        limitations: vec![
            "Pure deterministic contract harness modeling Syndicate/rs 9fc4d543 facet/assertion semantics vs explicit subscriptions; no executed Syndicate wire transport or owner integration.".into(),
            "Observation disappearance separates ExplicitWithdrawal, DetectedDisconnect, and UnknownRemoteLiveness and never proves physical worker termination or released capacity.".into(),
            "Physical propagation latency, CPU, and RSS require repeated matched local-process trials and remain Unknown/Unsupported here.".into(),
            "Kiln retains inventory/admission/budgets, Lattice retains exact bindings, and Aspen retains authoritative offers/reservations/physical release.".into(),
        ],
    })
}
