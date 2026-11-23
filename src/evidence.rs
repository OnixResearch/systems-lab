//! Issue #7: Versioned experiment manifests, provenance-preserving values,
//! artifact SHA-256 integrity, cohort compatibility validation, anti-leak checks,
//! non-overlapping cost accounting, synthetic re-evaluation, and domain-separated
//! memory-integrity (ECC) evidence.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::JsonValue;
use crate::sha256::{is_valid_sha256_hex, sha256_hex};
use crate::{compare, Scenario};

pub const MANIFEST_SCHEMA_V2: &str = "systems-lab.manifest.v2";
pub const MAX_BOUNDED_EVENTS: usize = 512;
pub const MAX_LOG_BYTES: usize = 262_144;

/// Explicit evidence class separating synthetic ticks, contract harnesses,
/// observation replays, live measurements, and unavailable external runtimes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceClass {
    SyntheticTicks,
    BoundedContractHarness,
    ReplayedObservations,
    LiveMeasurement,
    UnavailableExternalRuntime,
}

impl EvidenceClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SyntheticTicks => "synthetic_ticks",
            Self::BoundedContractHarness => "bounded_contract_harness",
            Self::ReplayedObservations => "replayed_observations",
            Self::LiveMeasurement => "live_measurement",
            Self::UnavailableExternalRuntime => "unavailable_external_runtime",
        }
    }

    pub fn permits_physical_throughput_claim(self) -> bool {
        matches!(self, Self::LiveMeasurement)
    }
}

/// Provenance-bearing value: absent, stale, or unsupported measurements NEVER
/// become zero or free capacity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceValue<T> {
    Measured(T),
    Derived(T),
    Unknown { reason: String },
    Unsupported { reason: String },
}

impl<T: Copy> EvidenceValue<T> {
    pub fn measured_or_derived(&self) -> Option<T> {
        match self {
            Self::Measured(v) | Self::Derived(v) => Some(*v),
            Self::Unknown { .. } | Self::Unsupported { .. } => None,
        }
    }

    pub fn is_unknown_or_unsupported(&self) -> bool {
        matches!(self, Self::Unknown { .. } | Self::Unsupported { .. })
    }
}

impl EvidenceValue<u64> {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Measured(v) => JsonValue::object([
                ("status", JsonValue::str("measured")),
                ("value", JsonValue::UInt(*v)),
            ]),
            Self::Derived(v) => JsonValue::object([
                ("status", JsonValue::str("derived")),
                ("value", JsonValue::UInt(*v)),
            ]),
            Self::Unknown { reason } => JsonValue::object([
                ("status", JsonValue::str("unknown")),
                ("value", JsonValue::Null),
                ("reason", JsonValue::str(reason)),
            ]),
            Self::Unsupported { reason } => JsonValue::object([
                ("status", JsonValue::str("unsupported")),
                ("value", JsonValue::Null),
                ("reason", JsonValue::str(reason)),
            ]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparationMode {
    Cold,
    DeclaredWarm,
    Unknown,
}

impl PreparationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::DeclaredWarm => "declared_warm",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevisionBinding {
    Recorded { revision: String },
    NotRecorded { reason: String },
    Missing { reason: String },
}

impl RevisionBinding {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Recorded { revision } => JsonValue::object([
                ("status", JsonValue::str("recorded")),
                ("revision", JsonValue::str(revision)),
            ]),
            Self::NotRecorded { reason } => JsonValue::object([
                ("status", JsonValue::str("not_recorded")),
                ("revision", JsonValue::Null),
                ("reason", JsonValue::str(reason)),
            ]),
            Self::Missing { reason } => JsonValue::object([
                ("status", JsonValue::str("missing")),
                ("revision", JsonValue::Null),
                ("reason", JsonValue::str(reason)),
            ]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockBasis {
    pub kind: String,
    pub comparable_across_nodes: bool,
    pub uncertainty_bound_ns: EvidenceValue<u64>,
    pub unit_label: String,
}

impl ClockBasis {
    pub fn logical_ticks() -> Self {
        Self {
            kind: "logical_ticks".into(),
            comparable_across_nodes: false,
            uncertainty_bound_ns: EvidenceValue::Unsupported {
                reason: "logical ticks are not wall-clock nanoseconds".into(),
            },
            unit_label: "logical_tick".into(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("kind", JsonValue::str(&self.kind)),
            (
                "comparable_across_nodes",
                JsonValue::Bool(self.comparable_across_nodes),
            ),
            ("uncertainty_bound_ns", self.uncertainty_bound_ns.to_json()),
            ("unit_label", JsonValue::str(&self.unit_label)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveLimits {
    pub worker_limit: usize,
    pub service_limit: usize,
    pub queue_limit: usize,
    pub max_attempts: u32,
    pub deadline_ticks: u64,
    pub output_byte_limit: usize,
    pub event_trace_limit: usize,
}

impl EffectiveLimits {
    pub fn validate(&self) -> Result<(), String> {
        if self.worker_limit == 0
            || self.service_limit == 0
            || self.max_attempts == 0
            || self.deadline_ticks == 0
            || self.output_byte_limit == 0
            || self.event_trace_limit == 0
            || self.event_trace_limit > MAX_BOUNDED_EVENTS
        {
            return Err("effective limits must be positive and event trace bounded <= 512".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("worker_limit", JsonValue::UInt(self.worker_limit as u64)),
            ("service_limit", JsonValue::UInt(self.service_limit as u64)),
            ("queue_limit", JsonValue::UInt(self.queue_limit as u64)),
            (
                "max_attempts",
                JsonValue::UInt(u64::from(self.max_attempts)),
            ),
            ("deadline_ticks", JsonValue::UInt(self.deadline_ticks)),
            (
                "output_byte_limit",
                JsonValue::UInt(self.output_byte_limit as u64),
            ),
            (
                "event_trace_limit",
                JsonValue::UInt(self.event_trace_limit as u64),
            ),
        ])
    }
}

/// Separate publication completeness from task outcome, replay qualification,
/// and statistical replication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationState {
    CompleteWithAllTasksSucceeded,
    CompleteWithFailedOrUnfinishedTasks,
    IncompletePublication,
}

impl PublicationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompleteWithAllTasksSucceeded => "complete_with_all_tasks_succeeded",
            Self::CompleteWithFailedOrUnfinishedTasks => "complete_with_failed_or_unfinished_tasks",
            Self::IncompletePublication => "incomplete_publication",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayQualification {
    NotAttempted,
    DeterministicRerunOnly,
    ContractHarnessTraceReplay,
    QualifiedExternalSystemReplay,
}

impl ReplayQualification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAttempted => "not_attempted",
            Self::DeterministicRerunOnly => "deterministic_rerun_only",
            Self::ContractHarnessTraceReplay => "contract_harness_trace_replay",
            Self::QualifiedExternalSystemReplay => "qualified_external_system_replay",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatisticalReplication {
    NoneDeterministicFixture,
    PairedLiveTrials { trials: u32 },
}

impl StatisticalReplication {
    pub fn to_json(self) -> JsonValue {
        match self {
            Self::NoneDeterministicFixture => JsonValue::object([
                ("status", JsonValue::str("none_deterministic_fixture")),
                ("trials", JsonValue::UInt(0)),
                (
                    "note",
                    JsonValue::str(
                        "repeated deterministic output checks reproducibility only, not statistical evidence",
                    ),
                ),
            ]),
            Self::PairedLiveTrials { trials } => JsonValue::object([
                ("status", JsonValue::str("paired_live_trials")),
                ("trials", JsonValue::UInt(u64::from(trials))),
            ]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComparativeOutcome {
    Improvement,
    NoImprovement,
    Regression,
    Inconclusive,
    Unsupported,
}

impl ComparativeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Improvement => "improvement",
            Self::NoImprovement => "no_improvement",
            Self::Regression => "regression",
            Self::Inconclusive => "inconclusive",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Non-overlapping cost & shared-deployment accounting record.
/// Resident deployment allocation is keyed by deployment_generation and counted ONCE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonOverlappingCostLedger {
    pub deployment_generation: String,
    pub shared_resident_allocation_mib: EvidenceValue<u64>,
    pub per_client_request_cost_units: BTreeMap<String, EvidenceValue<u64>>,
    pub unsuccessful_attempt_cost_units: EvidenceValue<u64>,
    pub cleanup_cost_units: EvidenceValue<u64>,
}

impl NonOverlappingCostLedger {
    /// Total known request/failure/cleanup cost units without multiplying the
    /// shared resident deployment allocation by client count.
    pub fn known_activity_cost_units(&self) -> u64 {
        let mut sum = 0u64;
        for v in self.per_client_request_cost_units.values() {
            if let Some(n) = v.measured_or_derived() {
                sum = sum.saturating_add(n);
            }
        }
        if let Some(n) = self.unsuccessful_attempt_cost_units.measured_or_derived() {
            sum = sum.saturating_add(n);
        }
        if let Some(n) = self.cleanup_cost_units.measured_or_derived() {
            sum = sum.saturating_add(n);
        }
        sum
    }

    pub fn unknown_component_count(&self) -> usize {
        let mut count = 0;
        if self
            .shared_resident_allocation_mib
            .is_unknown_or_unsupported()
        {
            count += 1;
        }
        for v in self.per_client_request_cost_units.values() {
            if v.is_unknown_or_unsupported() {
                count += 1;
            }
        }
        if self
            .unsuccessful_attempt_cost_units
            .is_unknown_or_unsupported()
        {
            count += 1;
        }
        if self.cleanup_cost_units.is_unknown_or_unsupported() {
            count += 1;
        }
        count
    }

    pub fn to_json(&self) -> JsonValue {
        let mut clients = BTreeMap::new();
        for (k, v) in &self.per_client_request_cost_units {
            clients.insert(k.clone(), v.to_json());
        }
        JsonValue::object([
            (
                "deployment_generation",
                JsonValue::str(&self.deployment_generation),
            ),
            ("resident_deployment_counted_once", JsonValue::Bool(true)),
            (
                "shared_resident_allocation_mib",
                self.shared_resident_allocation_mib.to_json(),
            ),
            ("per_client_request_cost_units", JsonValue::Object(clients)),
            (
                "unsuccessful_attempt_cost_units",
                self.unsuccessful_attempt_cost_units.to_json(),
            ),
            ("cleanup_cost_units", self.cleanup_cost_units.to_json()),
            (
                "known_activity_cost_units",
                JsonValue::UInt(self.known_activity_cost_units()),
            ),
            (
                "unknown_component_count",
                JsonValue::UInt(self.unknown_component_count() as u64),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Sunshowers ECC / Hardware Memory-Integrity Evidence (#7 comment)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryDomain {
    HostMemory,
    DeviceMemory,
}

impl MemoryDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostMemory => "host_memory",
            Self::DeviceMemory => "device_memory",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryCapabilityState {
    Capable,
    NotCapable,
    Unknown,
    Unsupported,
}

impl MemoryCapabilityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Capable => "capable",
            Self::NotCapable => "not_capable",
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryEnabledMode {
    Enabled,
    Disabled,
    NotEstablished,
    Unknown,
    Unsupported,
}

impl MemoryEnabledMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::NotEstablished => "not_established",
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationAvailability {
    Available,
    Absent,
    Unknown,
    Unsupported,
}

impl ObservationAvailability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Absent => "absent",
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorCounterObservation {
    Measured { pre: u64, post: u64 },
    CounterReset { pre: u64, post: u64 },
    CounterWrapped { pre: u64, post: u64 },
    RebootObserved { note: String },
    Absent { reason: String },
    Unsupported { reason: String },
    Unknown { reason: String },
}

impl ErrorCounterObservation {
    pub fn delta_if_monotonic(&self) -> Option<u64> {
        match self {
            Self::Measured { pre, post } if post >= pre => Some(post - pre),
            _ => None,
        }
    }

    pub fn is_explicitly_reported_error(&self) -> bool {
        matches!(self, Self::Measured { pre, post } if post > pre)
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Measured { pre, post } => JsonValue::object([
                ("status", JsonValue::str("measured")),
                ("pre", JsonValue::UInt(*pre)),
                ("post", JsonValue::UInt(*post)),
                (
                    "delta",
                    if post >= pre {
                        JsonValue::UInt(post - pre)
                    } else {
                        JsonValue::Null
                    },
                ),
            ]),
            Self::CounterReset { pre, post } => JsonValue::object([
                ("status", JsonValue::str("counter_reset")),
                ("pre", JsonValue::UInt(*pre)),
                ("post", JsonValue::UInt(*post)),
                ("delta", JsonValue::Null),
            ]),
            Self::CounterWrapped { pre, post } => JsonValue::object([
                ("status", JsonValue::str("counter_wrapped")),
                ("pre", JsonValue::UInt(*pre)),
                ("post", JsonValue::UInt(*post)),
                ("delta", JsonValue::Null),
            ]),
            Self::RebootObserved { note } => JsonValue::object([
                ("status", JsonValue::str("reboot_observed")),
                ("note", JsonValue::str(note)),
                ("delta", JsonValue::Null),
            ]),
            Self::Absent { reason } => JsonValue::object([
                ("status", JsonValue::str("absent")),
                ("reason", JsonValue::str(reason)),
                ("delta", JsonValue::Null),
            ]),
            Self::Unsupported { reason } => JsonValue::object([
                ("status", JsonValue::str("unsupported")),
                ("reason", JsonValue::str(reason)),
                ("delta", JsonValue::Null),
            ]),
            Self::Unknown { reason } => JsonValue::object([
                ("status", JsonValue::str("unknown")),
                ("reason", JsonValue::str(reason)),
                ("delta", JsonValue::Null),
            ]),
        }
    }
}

/// Optional provenance-bearing memory-integrity observation for one explicit
/// memory domain (HostMemory OR DeviceMemory, never conflated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryIntegrityRecord {
    pub case_id: String,
    pub platform_identity: String,
    pub firmware_version: String,
    pub kernel_version: String,
    pub reporting_driver_version: String,
    pub reporting_surface: String,
    pub affected_domain: MemoryDomain,
    pub capability: MemoryCapabilityState,
    pub reported_enabled_mode: MemoryEnabledMode,
    pub observation_availability: ObservationAvailability,
    pub source_method: String,
    pub acquisition_window: String,
    pub coverage_scope: String,
    pub driver_presence_sufficient: bool,
    pub corrected_errors: ErrorCounterObservation,
    pub uncorrected_errors: ErrorCounterObservation,
    pub run_retained_in_population: bool,
    pub interpretation_note: String,
}

impl MemoryIntegrityRecord {
    pub fn validate(&self) -> Result<(), String> {
        if self.platform_identity.is_empty()
            || self.reporting_surface.is_empty()
            || self.source_method.is_empty()
        {
            return Err(
                "memory-integrity record requires non-empty platform, surface, and source_method"
                    .into(),
            );
        }
        if self.driver_presence_sufficient {
            return Err(
                "driver/module presence alone is never sufficient to establish ECC mode".into(),
            );
        }
        if !self.run_retained_in_population {
            return Err("affected runs must be retained in the complete outcome population, never silently dropped".into());
        }
        if let ErrorCounterObservation::Measured { pre, post } = self.corrected_errors {
            if post < pre {
                return Err("decreasing corrected counter must be labeled CounterReset or CounterWrapped, not Measured".into());
            }
        }
        if let ErrorCounterObservation::Measured { pre, post } = self.uncorrected_errors {
            if post < pre {
                return Err("decreasing uncorrected counter must be labeled CounterReset or CounterWrapped, not Measured".into());
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("platform_identity", JsonValue::str(&self.platform_identity)),
            ("firmware_version", JsonValue::str(&self.firmware_version)),
            ("kernel_version", JsonValue::str(&self.kernel_version)),
            (
                "reporting_driver_version",
                JsonValue::str(&self.reporting_driver_version),
            ),
            ("reporting_surface", JsonValue::str(&self.reporting_surface)),
            (
                "affected_domain",
                JsonValue::str(self.affected_domain.as_str()),
            ),
            ("capability", JsonValue::str(self.capability.as_str())),
            (
                "reported_enabled_mode",
                JsonValue::str(self.reported_enabled_mode.as_str()),
            ),
            (
                "observation_availability",
                JsonValue::str(self.observation_availability.as_str()),
            ),
            ("source_method", JsonValue::str(&self.source_method)),
            (
                "acquisition_window",
                JsonValue::str(&self.acquisition_window),
            ),
            ("coverage_scope", JsonValue::str(&self.coverage_scope)),
            (
                "driver_presence_sufficient",
                JsonValue::Bool(self.driver_presence_sufficient),
            ),
            ("corrected_errors", self.corrected_errors.to_json()),
            ("uncorrected_errors", self.uncorrected_errors.to_json()),
            (
                "run_retained_in_population",
                JsonValue::Bool(self.run_retained_in_population),
            ),
            (
                "interpretation_note",
                JsonValue::str(&self.interpretation_note),
            ),
        ])
    }
}

/// Deterministic fixture suite covering every ECC/memory-integrity edge case
/// required by Issue #7's Sunshowers comment.
pub fn memory_integrity_fixtures() -> Vec<MemoryIntegrityRecord> {
    vec![
        MemoryIntegrityRecord {
            case_id: "capable-but-not-established-enabled".into(),
            platform_identity: "fixture-host-am5-profile".into(),
            firmware_version: "uefi-fixture-1.0".into(),
            kernel_version: "linux-fixture-6.12".into(),
            reporting_driver_version: "edac-fixture-unloaded".into(),
            reporting_surface: "dmi-smbios-type17-readonly".into(),
            affected_domain: MemoryDomain::HostMemory,
            capability: MemoryCapabilityState::Capable,
            reported_enabled_mode: MemoryEnabledMode::NotEstablished,
            observation_availability: ObservationAvailability::Absent,
            source_method: "dmidecode-type17-fixture".into(),
            acquisition_window: "pre-run-only".into(),
            coverage_scope: "host_dimm_inventory_only".into(),
            driver_presence_sufficient: false,
            corrected_errors: ErrorCounterObservation::Absent {
                reason: "DMI describes ECC-capable DIMMs only; memory controller mode unestablished".into(),
            },
            uncorrected_errors: ErrorCounterObservation::Absent {
                reason: "no active EDAC controller counter surface".into(),
            },
            run_retained_in_population: true,
            interpretation_note: "DIMM capability does not establish memory-controller ECC enabled mode.".into(),
        },
        MemoryIntegrityRecord {
            case_id: "enabled-but-never-observed-correction".into(),
            platform_identity: "fixture-host-edac-profile".into(),
            firmware_version: "uefi-fixture-2.1".into(),
            kernel_version: "linux-fixture-6.12".into(),
            reporting_driver_version: "amd64_edac-fixture-3.5".into(),
            reporting_surface: "sysfs-edac-mc0-readonly".into(),
            affected_domain: MemoryDomain::HostMemory,
            capability: MemoryCapabilityState::Capable,
            reported_enabled_mode: MemoryEnabledMode::Enabled,
            observation_availability: ObservationAvailability::Available,
            source_method: "linux-edac-sysfs-readonly-fixture".into(),
            acquisition_window: "pre-and-post-trial".into(),
            coverage_scope: "host_mc0_channels_only".into(),
            driver_presence_sufficient: false,
            corrected_errors: ErrorCounterObservation::Measured { pre: 0, post: 0 },
            uncorrected_errors: ErrorCounterObservation::Measured { pre: 0, post: 0 },
            run_retained_in_population: true,
            interpretation_note: "Zero observed errors does not prove correction was exercised or that memory is fault-free.".into(),
        },
        MemoryIntegrityRecord {
            case_id: "absent-counters".into(),
            platform_identity: "fixture-host-no-edac".into(),
            firmware_version: "uefi-fixture-1.0".into(),
            kernel_version: "linux-fixture-6.12".into(),
            reporting_driver_version: "none".into(),
            reporting_surface: "sysfs-edac-absent".into(),
            affected_domain: MemoryDomain::HostMemory,
            capability: MemoryCapabilityState::Unknown,
            reported_enabled_mode: MemoryEnabledMode::Unknown,
            observation_availability: ObservationAvailability::Absent,
            source_method: "readonly-sysfs-probe-fixture".into(),
            acquisition_window: "pre-and-post-trial".into(),
            coverage_scope: "none".into(),
            driver_presence_sufficient: false,
            corrected_errors: ErrorCounterObservation::Absent {
                reason: "no EDAC reporting files present on host".into(),
            },
            uncorrected_errors: ErrorCounterObservation::Absent {
                reason: "no EDAC reporting files present on host".into(),
            },
            run_retained_in_population: true,
            interpretation_note: "Absent counters remain absent/unknown and never become zero errors.".into(),
        },
        MemoryIntegrityRecord {
            case_id: "changed-or-reset-counters".into(),
            platform_identity: "fixture-host-edac-profile".into(),
            firmware_version: "uefi-fixture-2.1".into(),
            kernel_version: "linux-fixture-6.12".into(),
            reporting_driver_version: "amd64_edac-fixture-3.5".into(),
            reporting_surface: "sysfs-edac-mc0-readonly".into(),
            affected_domain: MemoryDomain::HostMemory,
            capability: MemoryCapabilityState::Capable,
            reported_enabled_mode: MemoryEnabledMode::Enabled,
            observation_availability: ObservationAvailability::Available,
            source_method: "linux-edac-sysfs-readonly-fixture".into(),
            acquisition_window: "pre-and-post-trial".into(),
            coverage_scope: "host_mc0_channels_only".into(),
            driver_presence_sufficient: false,
            corrected_errors: ErrorCounterObservation::CounterReset { pre: 12, post: 1 },
            uncorrected_errors: ErrorCounterObservation::Measured { pre: 0, post: 0 },
            run_retained_in_population: true,
            interpretation_note: "Post counter decreased below pre counter; marked CounterReset with null delta and run retained under declared interpretation policy.".into(),
        },
        MemoryIntegrityRecord {
            case_id: "explicitly-reported-error".into(),
            platform_identity: "fixture-host-edac-profile".into(),
            firmware_version: "uefi-fixture-2.1".into(),
            kernel_version: "linux-fixture-6.12".into(),
            reporting_driver_version: "amd64_edac-fixture-3.5".into(),
            reporting_surface: "sysfs-edac-mc0-readonly".into(),
            affected_domain: MemoryDomain::HostMemory,
            capability: MemoryCapabilityState::Capable,
            reported_enabled_mode: MemoryEnabledMode::Enabled,
            observation_availability: ObservationAvailability::Available,
            source_method: "linux-edac-sysfs-readonly-fixture".into(),
            acquisition_window: "pre-and-post-trial".into(),
            coverage_scope: "host_mc0_channels_only".into(),
            driver_presence_sufficient: false,
            corrected_errors: ErrorCounterObservation::Measured { pre: 0, post: 2 },
            uncorrected_errors: ErrorCounterObservation::Measured { pre: 0, post: 1 },
            run_retained_in_population: true,
            interpretation_note: "Observed CE/UE events are flagged and the affected run stays in the complete population rather than being silently dropped.".into(),
        },
        MemoryIntegrityRecord {
            case_id: "device-memory-separate-from-host".into(),
            platform_identity: "fixture-accelerator-cohort".into(),
            firmware_version: "vbios-fixture-unknown".into(),
            kernel_version: "linux-fixture-6.12".into(),
            reporting_driver_version: "gpu-telemetry-unavailable".into(),
            reporting_surface: "device-vram-telemetry-absent".into(),
            affected_domain: MemoryDomain::DeviceMemory,
            capability: MemoryCapabilityState::Unknown,
            reported_enabled_mode: MemoryEnabledMode::Unknown,
            observation_availability: ObservationAvailability::Unsupported,
            source_method: "device-provider-readonly-unavailable".into(),
            acquisition_window: "not-acquired".into(),
            coverage_scope: "device_memory_unobserved".into(),
            driver_presence_sufficient: false,
            corrected_errors: ErrorCounterObservation::Unsupported {
                reason: "host EDAC coverage never implies device memory coverage".into(),
            },
            uncorrected_errors: ErrorCounterObservation::Unsupported {
                reason: "host EDAC coverage never implies device memory coverage".into(),
            },
            run_retained_in_population: true,
            interpretation_note: "Host memory and device memory domains are kept strictly separate.".into(),
        },
    ]
}

// ---------------------------------------------------------------------------
// Versioned Manifest & Validation (#7)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CohortSignature {
    pub workload_id: String,
    pub task_checker_id: String,
    pub model_envelope_id: String,
    pub budget_id: String,
    pub preparation: PreparationMode,
    pub hardware_cohort_id: String,
}

impl CohortSignature {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("workload_id", JsonValue::str(&self.workload_id)),
            ("task_checker_id", JsonValue::str(&self.task_checker_id)),
            ("model_envelope_id", JsonValue::str(&self.model_envelope_id)),
            ("budget_id", JsonValue::str(&self.budget_id)),
            ("preparation", JsonValue::str(self.preparation.as_str())),
            (
                "hardware_cohort_id",
                JsonValue::str(&self.hardware_cohort_id),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExperimentManifest {
    pub schema: String,
    pub run_id: String,
    pub experiment_id: String,
    pub evidence_class: EvidenceClass,
    pub lab_revision: RevisionBinding,
    pub source_revisions: BTreeMap<String, RevisionBinding>,
    pub cohort: CohortSignature,
    pub policy_parameters: BTreeMap<String, String>,
    pub effective_limits: EffectiveLimits,
    pub adapter_identity: String,
    pub backend_identity: String,
    pub model_identity: String,
    pub measurement_instruments: Vec<String>,
    pub clock_basis: ClockBasis,
    pub publication_state: PublicationState,
    pub replay_qualification: ReplayQualification,
    pub statistical_replication: StatisticalReplication,
    pub complete_marker_present: bool,
    pub artifact_sha256: BTreeMap<String, String>,
    pub cost_ledger: Option<NonOverlappingCostLedger>,
    pub memory_integrity: Vec<MemoryIntegrityRecord>,
    pub practical_threshold_note: String,
    pub outcome: ComparativeOutcome,
    pub authority_disclaimer: String,
}

impl ExperimentManifest {
    pub fn to_json(&self) -> JsonValue {
        let mut src_revs = BTreeMap::new();
        for (k, v) in &self.source_revisions {
            src_revs.insert(k.clone(), v.to_json());
        }
        let mut policy_params = BTreeMap::new();
        for (k, v) in &self.policy_parameters {
            policy_params.insert(k.clone(), JsonValue::str(v));
        }
        let mut digests = BTreeMap::new();
        for (k, v) in &self.artifact_sha256 {
            digests.insert(k.clone(), JsonValue::str(v));
        }
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            ("run_id", JsonValue::str(&self.run_id)),
            ("experiment_id", JsonValue::str(&self.experiment_id)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            ("lab_revision", self.lab_revision.to_json()),
            ("source_revisions", JsonValue::Object(src_revs)),
            ("cohort", self.cohort.to_json()),
            ("policy_parameters", JsonValue::Object(policy_params)),
            ("effective_limits", self.effective_limits.to_json()),
            ("adapter_identity", JsonValue::str(&self.adapter_identity)),
            ("backend_identity", JsonValue::str(&self.backend_identity)),
            ("model_identity", JsonValue::str(&self.model_identity)),
            (
                "measurement_instruments",
                JsonValue::Array(
                    self.measurement_instruments
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            ("clock_basis", self.clock_basis.to_json()),
            (
                "publication_state",
                JsonValue::str(self.publication_state.as_str()),
            ),
            (
                "replay_qualification",
                JsonValue::str(self.replay_qualification.as_str()),
            ),
            (
                "statistical_replication",
                self.statistical_replication.to_json(),
            ),
            (
                "complete_marker_present",
                JsonValue::Bool(self.complete_marker_present),
            ),
            ("artifact_sha256", JsonValue::Object(digests)),
            (
                "cost_ledger",
                self.cost_ledger
                    .as_ref()
                    .map_or(JsonValue::Null, NonOverlappingCostLedger::to_json),
            ),
            (
                "memory_integrity",
                JsonValue::Array(
                    self.memory_integrity
                        .iter()
                        .map(MemoryIntegrityRecord::to_json)
                        .collect(),
                ),
            ),
            (
                "practical_threshold_note",
                JsonValue::str(&self.practical_threshold_note),
            ),
            ("outcome", JsonValue::str(self.outcome.as_str())),
            (
                "authority_disclaimer",
                JsonValue::str(&self.authority_disclaimer),
            ),
        ])
    }
}

/// Detect forbidden secret patterns or host-specific `/home/` path leaks.
pub fn scan_for_forbidden_content(label: &str, text: &str) -> Result<(), String> {
    if text.len() > MAX_LOG_BYTES {
        return Err(format!(
            "artifact {label} exceeds bounded size limit ({} > {MAX_LOG_BYTES} bytes)",
            text.len()
        ));
    }
    const FORBIDDEN_SUBSTRINGS: &[&str] = &[
        "/home/",
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "Bearer ",
        "ghp_",
        "sk-live-",
        "AWS_SECRET_ACCESS_KEY",
    ];
    for needle in FORBIDDEN_SUBSTRINGS {
        if text.contains(needle) {
            return Err(format!(
                "artifact {label} contains forbidden secret or host path pattern: {needle}"
            ));
        }
    }
    Ok(())
}

/// Validate manifest structure, limits, publication semantics, and anti-leak rules.
pub fn validate_manifest(manifest: &ExperimentManifest) -> Result<(), String> {
    if manifest.schema != MANIFEST_SCHEMA_V2 {
        return Err(format!(
            "unsupported manifest schema: {} (expected {MANIFEST_SCHEMA_V2})",
            manifest.schema
        ));
    }
    if manifest.run_id.is_empty()
        || manifest.experiment_id.is_empty()
        || manifest.adapter_identity.is_empty()
        || manifest.backend_identity.is_empty()
        || manifest.model_identity.is_empty()
    {
        return Err("manifest identities must be explicitly pinned (no implicit defaults)".into());
    }
    if manifest.measurement_instruments.is_empty() {
        return Err("measurement_instruments must explicitly name instruments or 'none'".into());
    }
    manifest.effective_limits.validate()?;
    if manifest.complete_marker_present
        && manifest.publication_state == PublicationState::IncompletePublication
    {
        return Err("COMPLETE marker cannot be present on an IncompletePublication".into());
    }
    if !manifest.complete_marker_present
        && manifest.publication_state != PublicationState::IncompletePublication
    {
        return Err(
            "missing COMPLETE marker must classify publication as IncompletePublication".into(),
        );
    }
    for (name, digest) in &manifest.artifact_sha256 {
        if name.is_empty() || name.contains("..") || name.starts_with('/') {
            return Err(format!("invalid relative artifact path: {name}"));
        }
        if !is_valid_sha256_hex(digest) {
            return Err(format!("invalid SHA-256 digest for {name}"));
        }
    }
    for record in &manifest.memory_integrity {
        record.validate()?;
    }
    if !manifest.authority_disclaimer.contains("no authority")
        && !manifest.authority_disclaimer.contains("does not grant")
    {
        return Err("manifest must carry explicit non-authority disclaimer".into());
    }
    let rendered = manifest.to_json().to_pretty_string();
    scan_for_forbidden_content("manifest.json", &rendered)?;
    Ok(())
}

/// Verify that supplied artifacts match every SHA-256 entry in the manifest,
/// contain no crossed run IDs, and pass secret/size checks.
pub fn validate_artifact_bundle(
    manifest: &ExperimentManifest,
    files: &BTreeMap<String, Vec<u8>>,
    complete_marker_bytes: Option<&[u8]>,
) -> Result<(), String> {
    validate_manifest(manifest)?;
    match (manifest.complete_marker_present, complete_marker_bytes) {
        (true, Some([])) => {}
        (true, Some(_)) => return Err("COMPLETE marker must be empty (0 bytes)".into()),
        (true, None) => {
            return Err("manifest claims COMPLETE marker present, but file is missing".into())
        }
        (false, Some(_)) => {
            return Err("unexpected COMPLETE marker present on incomplete publication".into())
        }
        (false, None) => {
            return Err("incomplete publication: COMPLETE marker absent".into());
        }
    }
    for (name, expected_digest) in &manifest.artifact_sha256 {
        let Some(bytes) = files.get(name) else {
            return Err(format!("missing artifact required by manifest: {name}"));
        };
        let actual = sha256_hex(bytes);
        if &actual != expected_digest {
            return Err(format!(
                "integrity mismatch for {name}: expected {expected_digest}, got {actual}"
            ));
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            scan_for_forbidden_content(name, text)?;
            // Structurally parse JSON artifacts to detect crossed run_id regardless of formatting.
            if name.ends_with(".json") {
                let parsed = crate::json::parse_json(text)
                    .map_err(|e| format!("invalid JSON artifact {name}: {e}"))?;
                if let Some(embedded_run_id) = parsed.get("run_id").and_then(JsonValue::as_str) {
                    if embedded_run_id != manifest.run_id {
                        return Err(format!(
                            "crossed artifact run_id in {name}: expected {}, found {embedded_run_id}",
                            manifest.run_id
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validate that two cohorts are comparable: every mismatch must be listed in
/// `declared_experimental_factors` or comparison is rejected.
pub fn validate_cohort_compatibility(
    baseline: &CohortSignature,
    candidate: &CohortSignature,
    declared_experimental_factors: &BTreeSet<String>,
) -> Result<(), String> {
    let checks = [
        ("workload_id", baseline.workload_id == candidate.workload_id),
        (
            "task_checker_id",
            baseline.task_checker_id == candidate.task_checker_id,
        ),
        (
            "model_envelope_id",
            baseline.model_envelope_id == candidate.model_envelope_id,
        ),
        ("budget_id", baseline.budget_id == candidate.budget_id),
        ("preparation", baseline.preparation == candidate.preparation),
        (
            "hardware_cohort_id",
            baseline.hardware_cohort_id == candidate.hardware_cohort_id,
        ),
    ];
    let mut undeclared = Vec::new();
    for (field, matches) in checks {
        if !matches && !declared_experimental_factors.contains(field) {
            undeclared.push(field);
        }
    }
    if !undeclared.is_empty() {
        return Err(format!(
            "undeclared cohort mismatch across arms: {}",
            undeclared.join(", ")
        ));
    }
    Ok(())
}

/// Deterministic re-evaluation check for a synthetic seed record:
/// re-runs `compare(scenario)` and verifies exact agreement against expected
/// digest of the canonical arm summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticReevaluationReport {
    pub scenario_id: String,
    pub reevaluated_digest: String,
    pub matches_recorded_digest: bool,
    pub evidence_class: EvidenceClass,
    pub replay_qualification: ReplayQualification,
}

pub fn reevaluate_synthetic_record(
    scenario: &Scenario,
    recorded_digest: &str,
) -> Result<SyntheticReevaluationReport, String> {
    let arms = compare(scenario)?;
    let canonical = JsonValue::Array(
        arms.iter()
            .map(|arm| {
                JsonValue::object([
                    ("policy", JsonValue::str(arm.policy.name())),
                    ("planned", JsonValue::UInt(arm.population.planned as u64)),
                    (
                        "completed",
                        JsonValue::UInt(arm.population.completed as u64),
                    ),
                    ("failed", JsonValue::UInt(arm.population.failed as u64)),
                    (
                        "unfinished",
                        JsonValue::UInt(arm.population.unfinished as u64),
                    ),
                    ("attempts", JsonValue::UInt(arm.population.attempts)),
                    ("rejections", JsonValue::UInt(arm.population.rejections)),
                    ("makespan_ticks", JsonValue::opt_u64(arm.makespan_ticks)),
                ])
            })
            .collect(),
    );
    let digest = sha256_hex(canonical.to_pretty_string().as_bytes());
    Ok(SyntheticReevaluationReport {
        scenario_id: scenario.id.clone(),
        matches_recorded_digest: digest == recorded_digest,
        reevaluated_digest: digest,
        evidence_class: EvidenceClass::SyntheticTicks,
        replay_qualification: ReplayQualification::DeterministicRerunOnly,
    })
}

/// Build the canonical Batch 1 `#7` validation fixture bundle demonstrating:
/// - versioned manifest validation
/// - synthetic seed deterministic re-evaluation
/// - controlled adapter record validation
/// - cohort mismatch rejection vs declared factor allowance
/// - integrity tamper / missing / crossed / incomplete publication rejection
/// - ECC / memory-integrity domain-separated fixtures
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestCheckSuiteReport {
    pub manifest: ExperimentManifest,
    pub synthetic_reevaluation: SyntheticReevaluationReport,
    pub controlled_adapter_valid: bool,
    pub cohort_mismatch_rejected: bool,
    pub declared_factor_allowed: bool,
    pub tamper_rejected: bool,
    pub incomplete_publication_distinguished: bool,
    pub secret_leak_rejected: bool,
    pub ecc_fixtures: Vec<MemoryIntegrityRecord>,
}

pub fn run_manifest_validation_suite() -> Result<ManifestCheckSuiteReport, String> {
    let scenario = crate::fixture::shared_serving();
    let baseline_reeval = reevaluate_synthetic_record(&scenario, "")?;
    let synthetic_reevaluation =
        reevaluate_synthetic_record(&scenario, &baseline_reeval.reevaluated_digest)?;
    if !synthetic_reevaluation.matches_recorded_digest {
        return Err("deterministic synthetic re-evaluation failed to reproduce digest".into());
    }

    let ecc_fixtures = memory_integrity_fixtures();
    for rec in &ecc_fixtures {
        rec.validate()?;
    }

    let adapter_payload = JsonValue::object([
        ("run_id", JsonValue::str("batch1-manifest-check-v1")),
        (
            "evidence_class",
            JsonValue::str(EvidenceClass::BoundedContractHarness.as_str()),
        ),
        ("planned_tasks", JsonValue::UInt(12)),
        ("completed_tasks", JsonValue::UInt(10)),
        ("failed_tasks", JsonValue::UInt(2)),
    ])
    .to_pretty_string();
    let adapter_digest = sha256_hex(adapter_payload.as_bytes());

    let mut source_revisions = BTreeMap::new();
    source_revisions.insert(
        "kiln".into(),
        RevisionBinding::Recorded {
            revision: "40a0ffc5a6b23a24737f9bb02137f6268a58bedb".into(),
        },
    );
    source_revisions.insert(
        "lattice".into(),
        RevisionBinding::Recorded {
            revision: "c6da59566a896f432f8c3a8f419033364e376cf2".into(),
        },
    );
    source_revisions.insert(
        "aspen-molten".into(),
        RevisionBinding::Recorded {
            revision: "7c854d24d143ce788458e73e38500cfd31153896".into(),
        },
    );
    source_revisions.insert(
        "chaoscontrol".into(),
        RevisionBinding::Recorded {
            revision: "ec8aa799bad4735bf1028a092ca39feb08fb4bb7".into(),
        },
    );

    let mut policy_parameters = BTreeMap::new();
    policy_parameters.insert("baseline_arm".into(), "fixed-fifo".into());
    policy_parameters.insert("candidate_arm".into(), "capacity-round-robin".into());

    let mut per_client = BTreeMap::new();
    per_client.insert("client-a".into(), EvidenceValue::Measured(18));
    per_client.insert("client-b".into(), EvidenceValue::Measured(18));

    let mut artifact_sha256 = BTreeMap::new();
    artifact_sha256.insert("adapter-record.json".into(), adapter_digest);

    let cohort = CohortSignature {
        workload_id: "shared-serving-v1".into(),
        task_checker_id: "independent-contract-checker-v1".into(),
        model_envelope_id: "pinned-model-envelope-v1".into(),
        budget_id: "matched-budget-v1".into(),
        preparation: PreparationMode::Cold,
        hardware_cohort_id: "device-free-contract-harness".into(),
    };

    let manifest = ExperimentManifest {
        schema: MANIFEST_SCHEMA_V2.into(),
        run_id: "batch1-manifest-check-v1".into(),
        experiment_id: "issue-7-evidence-validation".into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        lab_revision: RevisionBinding::NotRecorded {
            reason: "pre-commit deterministic contract run; bound by artifact SHA-256".into(),
        },
        source_revisions,
        cohort: cohort.clone(),
        policy_parameters,
        effective_limits: EffectiveLimits {
            worker_limit: 4,
            service_limit: 1,
            queue_limit: 1,
            max_attempts: 64,
            deadline_ticks: 64,
            output_byte_limit: 4096,
            event_trace_limit: 256,
        },
        adapter_identity: "bounded-contract-adapter-v1".into(),
        backend_identity: "none-device-free-harness".into(),
        model_identity: "contract-model-pin-v1".into(),
        measurement_instruments: vec!["deterministic-contract-counters".into()],
        clock_basis: ClockBasis::logical_ticks(),
        publication_state: PublicationState::CompleteWithFailedOrUnfinishedTasks,
        replay_qualification: ReplayQualification::DeterministicRerunOnly,
        statistical_replication: StatisticalReplication::NoneDeterministicFixture,
        complete_marker_present: true,
        artifact_sha256,
        cost_ledger: Some(NonOverlappingCostLedger {
            deployment_generation: "deploy-gen-1".into(),
            shared_resident_allocation_mib: EvidenceValue::Unknown {
                reason: "device-free harness has no physical GPU memory".into(),
            },
            per_client_request_cost_units: per_client,
            unsuccessful_attempt_cost_units: EvidenceValue::Measured(4),
            cleanup_cost_units: EvidenceValue::Measured(2),
        }),
        memory_integrity: ecc_fixtures.clone(),
        practical_threshold_note: "Validation gate requires zero integrity errors and zero undeclared cohort mismatches.".into(),
        outcome: ComparativeOutcome::NoImprovement,
        authority_disclaimer: "A valid evidence record does not grant execution, reservation, deletion, promotion, or release authority.".into(),
    };

    let mut files = BTreeMap::new();
    files.insert("adapter-record.json".into(), adapter_payload.into_bytes());
    validate_artifact_bundle(&manifest, &files, Some(b""))?;

    // Negative check 1: cohort mismatch rejected unless declared
    let mut warm_cohort = cohort.clone();
    warm_cohort.preparation = PreparationMode::DeclaredWarm;
    let cohort_mismatch_rejected =
        validate_cohort_compatibility(&cohort, &warm_cohort, &BTreeSet::new()).is_err();
    let declared_factor_allowed = validate_cohort_compatibility(
        &cohort,
        &warm_cohort,
        &BTreeSet::from(["preparation".to_string()]),
    )
    .is_ok();

    // Negative check 2: tampered artifact bytes rejected
    let mut tampered = files.clone();
    tampered.insert(
        "adapter-record.json".into(),
        b"{\"tampered\":true}".to_vec(),
    );
    let tamper_rejected = validate_artifact_bundle(&manifest, &tampered, Some(b"")).is_err();

    // Negative check 3: incomplete publication (absent COMPLETE) distinguished & rejected
    let mut incomplete = manifest.clone();
    incomplete.complete_marker_present = false;
    incomplete.publication_state = PublicationState::IncompletePublication;
    let incomplete_publication_distinguished =
        validate_artifact_bundle(&incomplete, &files, None).is_err();

    // Negative check 4: secret / host path leak rejected
    let secret_leak_rejected = scan_for_forbidden_content("leak.log", "token Bearer secret-123")
        .is_err()
        && scan_for_forbidden_content("path.log", "/home/example/file").is_err();

    Ok(ManifestCheckSuiteReport {
        manifest,
        synthetic_reevaluation,
        controlled_adapter_valid: true,
        cohort_mismatch_rejected,
        declared_factor_allowed,
        tamper_rejected,
        incomplete_publication_distinguished,
        secret_leak_rejected,
        ecc_fixtures,
    })
}

impl ManifestCheckSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str("systems-lab.issue7.validation.v1")),
            ("manifest", self.manifest.to_json()),
            (
                "synthetic_reevaluation",
                JsonValue::object([
                    (
                        "scenario_id",
                        JsonValue::str(&self.synthetic_reevaluation.scenario_id),
                    ),
                    (
                        "reevaluated_digest",
                        JsonValue::str(&self.synthetic_reevaluation.reevaluated_digest),
                    ),
                    (
                        "matches_recorded_digest",
                        JsonValue::Bool(self.synthetic_reevaluation.matches_recorded_digest),
                    ),
                    (
                        "evidence_class",
                        JsonValue::str(self.synthetic_reevaluation.evidence_class.as_str()),
                    ),
                    (
                        "replay_qualification",
                        JsonValue::str(self.synthetic_reevaluation.replay_qualification.as_str()),
                    ),
                ]),
            ),
            (
                "checks",
                JsonValue::object([
                    (
                        "controlled_adapter_valid",
                        JsonValue::Bool(self.controlled_adapter_valid),
                    ),
                    (
                        "cohort_mismatch_rejected",
                        JsonValue::Bool(self.cohort_mismatch_rejected),
                    ),
                    (
                        "declared_factor_allowed",
                        JsonValue::Bool(self.declared_factor_allowed),
                    ),
                    ("tamper_rejected", JsonValue::Bool(self.tamper_rejected)),
                    (
                        "incomplete_publication_distinguished",
                        JsonValue::Bool(self.incomplete_publication_distinguished),
                    ),
                    (
                        "secret_leak_rejected",
                        JsonValue::Bool(self.secret_leak_rejected),
                    ),
                ]),
            ),
            (
                "ecc_fixture_count",
                JsonValue::UInt(self.ecc_fixtures.len() as u64),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #7: Versioned Manifest & Evidence Validation Report\n\n\
             - **Evidence class**: `bounded_contract_harness` (local validation; no physical hardware or EDAC host probed)\n\
             - **Manifest schema**: `systems-lab.manifest.v2`\n\
             - **Synthetic re-evaluation**: `shared-serving-v1` digest matched (`deterministic_rerun_only`)\n\
             - **Authority**: A valid record does not grant execution, reservation, deletion, promotion, or release authority.\n\n\
             ## Gate checks\n\n\
             | Check | Observed |\n\
             | --- | --- |\n",
        );
        out.push_str(&format!(
            "| Controlled adapter record integrity | {} |\n",
            self.controlled_adapter_valid
        ));
        out.push_str(&format!(
            "| Undeclared cohort mismatch rejected | {} |\n",
            self.cohort_mismatch_rejected
        ));
        out.push_str(&format!(
            "| Declared experimental factor allowed | {} |\n",
            self.declared_factor_allowed
        ));
        out.push_str(&format!(
            "| Tampered artifact SHA-256 rejected | {} |\n",
            self.tamper_rejected
        ));
        out.push_str(&format!(
            "| Incomplete publication distinguished | {} |\n",
            self.incomplete_publication_distinguished
        ));
        out.push_str(&format!(
            "| Secret & host home-path leak rejected | {} |\n",
            self.secret_leak_rejected
        ));
        out.push_str("\n## Domain-separated memory-integrity (ECC) fixtures\n\n");
        out.push_str(
            "| Case | Domain | Capability | Enabled mode | Availability | Retained |\n\
             | --- | --- | --- | --- | --- | --- |\n",
        );
        for rec in &self.ecc_fixtures {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
                rec.case_id,
                rec.affected_domain.as_str(),
                rec.capability.as_str(),
                rec.reported_enabled_mode.as_str(),
                rec.observation_availability.as_str(),
                rec.run_retained_in_population
            ));
        }
        out
    }
}
