//! Issue #1: Controlled two-client shared-serving fixture with explicit adapter
//! lifecycle, paired cold/warm trials, provenance-labeled observations, fault
//! cases (delayed readiness, full queue, stale generation, cleanup failure),
//! transfer-free soft-affinity/load-escape, and separate device-free vs
//! unavailable-physical-runtime evidence.

use crate::evidence::{
    ComparativeOutcome, EffectiveLimits, EvidenceClass, EvidenceValue, PreparationMode,
};
use crate::json::JsonValue;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServingPin {
    pub model_id: String,
    pub config_id: String,
    pub backend_id: String,
    pub adapter_id: String,
    pub hardware_cohort_id: String,
    pub service_protocol_contract: String,
    pub lifecycle_source_contract: String,
    pub limits: EffectiveLimits,
}

impl ServingPin {
    pub fn validate(&self) -> Result<(), String> {
        if self.model_id.is_empty()
            || self.config_id.is_empty()
            || self.backend_id.is_empty()
            || self.adapter_id.is_empty()
            || self.hardware_cohort_id.is_empty()
        {
            return Err("all serving pin identities must be non-empty".into());
        }
        self.limits.validate()
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("model_id", JsonValue::str(&self.model_id)),
            ("config_id", JsonValue::str(&self.config_id)),
            ("backend_id", JsonValue::str(&self.backend_id)),
            ("adapter_id", JsonValue::str(&self.adapter_id)),
            (
                "hardware_cohort_id",
                JsonValue::str(&self.hardware_cohort_id),
            ),
            (
                "service_protocol_contract",
                JsonValue::str(&self.service_protocol_contract),
            ),
            (
                "lifecycle_source_contract",
                JsonValue::str(&self.lifecycle_source_contract),
            ),
            ("effective_limits", self.limits.to_json()),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterCapabilities {
    pub experiment_owned_resources_only: bool,
    pub registers_production_endpoint: bool,
    pub evicts_unrelated_models: bool,
    pub drops_host_wide_caches: bool,
    pub infers_allocation_authority_from_telemetry: bool,
    pub supports_queue_delay_counter: bool,
    pub supports_gpu_memory_counter: bool,
    pub supports_live_physical_host: bool,
}

impl AdapterCapabilities {
    /// Enforce Issue #1 isolation guardrails before any preparation effect.
    pub fn validate_isolation(&self) -> Result<(), String> {
        if !self.experiment_owned_resources_only {
            return Err("adapter must operate only on experiment-owned resources".into());
        }
        if self.registers_production_endpoint {
            return Err(
                "forbidden: experiment adapter must not register production endpoints".into(),
            );
        }
        if self.evicts_unrelated_models {
            return Err("forbidden: experiment adapter must not evict unrelated models".into());
        }
        if self.drops_host_wide_caches {
            return Err("forbidden: experiment adapter must not drop host-wide caches".into());
        }
        if self.infers_allocation_authority_from_telemetry {
            return Err("forbidden: telemetry cannot grant physical allocation authority".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "experiment_owned_resources_only",
                JsonValue::Bool(self.experiment_owned_resources_only),
            ),
            (
                "registers_production_endpoint",
                JsonValue::Bool(self.registers_production_endpoint),
            ),
            (
                "evicts_unrelated_models",
                JsonValue::Bool(self.evicts_unrelated_models),
            ),
            (
                "drops_host_wide_caches",
                JsonValue::Bool(self.drops_host_wide_caches),
            ),
            (
                "infers_allocation_authority_from_telemetry",
                JsonValue::Bool(self.infers_allocation_authority_from_telemetry),
            ),
            (
                "supports_queue_delay_counter",
                JsonValue::Bool(self.supports_queue_delay_counter),
            ),
            (
                "supports_gpu_memory_counter",
                JsonValue::Bool(self.supports_gpu_memory_counter),
            ),
            (
                "supports_live_physical_host",
                JsonValue::Bool(self.supports_live_physical_host),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationProvenance {
    Instrumented,
    Inferred,
    ModelListingPriorProbe,
}

impl ObservationProvenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instrumented => "instrumented",
            Self::Inferred => "inferred",
            Self::ModelListingPriorProbe => "model_listing_prior_probe_not_admission_capacity",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessSample {
    pub sample_tick: u64,
    pub service_generation: u64,
    pub ready: bool,
    pub provenance: ObservationProvenance,
    pub establishes_current_admission_capacity: bool,
}

impl ReadinessSample {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("sample_tick", JsonValue::UInt(self.sample_tick)),
            (
                "service_generation",
                JsonValue::UInt(self.service_generation),
            ),
            ("ready", JsonValue::Bool(self.ready)),
            ("provenance", JsonValue::str(self.provenance.as_str())),
            (
                "establishes_current_admission_capacity",
                JsonValue::Bool(self.establishes_current_admission_capacity),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenServingRequest {
    pub request_id: String,
    pub client_id: String,
    pub arrival_tick: u64,
    pub expected_service_generation: u64,
    pub service_ticks: u64,
    pub deadline_tick: u64,
    pub preferred_instance: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServingRequestOutcome {
    Completed,
    Rejected,
    Waiting,
    Failed,
    TimedOut,
    Unresolved,
}

impl ServingRequestOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Waiting => "waiting",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedRequestRecord {
    pub request_id: String,
    pub client_id: String,
    pub outcome: ServingRequestOutcome,
    pub admitted: bool,
    pub service_generation_observed: u64,
    pub queue_delay_ticks: EvidenceValue<u64>,
    pub completion_latency_ticks: EvidenceValue<u64>,
    pub provenance: ObservationProvenance,
    pub escaped_to_instance: Option<String>,
    pub note: String,
}

impl ObservedRequestRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("request_id", JsonValue::str(&self.request_id)),
            ("client_id", JsonValue::str(&self.client_id)),
            ("outcome", JsonValue::str(self.outcome.as_str())),
            ("admitted", JsonValue::Bool(self.admitted)),
            (
                "service_generation_observed",
                JsonValue::UInt(self.service_generation_observed),
            ),
            ("queue_delay_ticks", self.queue_delay_ticks.to_json()),
            (
                "completion_latency_ticks",
                self.completion_latency_ticks.to_json(),
            ),
            ("provenance", JsonValue::str(self.provenance.as_str())),
            (
                "escaped_to_instance",
                JsonValue::opt_str(self.escaped_to_instance.as_deref()),
            ),
            ("note", JsonValue::str(&self.note)),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupStatus {
    CleanedExperimentResources,
    CleanupFailedRetained,
}

impl CleanupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CleanedExperimentResources => "cleaned_experiment_resources",
            Self::CleanupFailedRetained => "cleanup_failed_retained",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServingArm {
    FixedBaseline,
    CapacityAware,
}

impl ServingArm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FixedBaseline => "fixed-baseline",
            Self::CapacityAware => "capacity-aware",
        }
    }
}

/// Bounded serving adapter contract covering all five lifecycle operations.
pub trait ServingAdapter {
    fn inspect_capabilities(&self) -> AdapterCapabilities;
    fn prepare_experiment(
        &mut self,
        pin: &ServingPin,
        preparation: PreparationMode,
    ) -> Result<ReadinessSample, String>;
    fn observe_service(&self, tick: u64) -> ReadinessSample;
    fn execute_request(
        &mut self,
        arm: ServingArm,
        req: &FrozenServingRequest,
    ) -> ObservedRequestRecord;
    fn cleanup(&mut self) -> CleanupStatus;
}

/// Deterministic device-free contract harness adapter implementing Issue #1's
/// required scenarios without fabricating physical measurements.
#[derive(Clone, Debug)]
pub struct ContractServingAdapter {
    pub ready_at_tick: u64,
    pub active_generation: u64,
    pub generation_rotates_at_tick: Option<(u64, u64)>,
    pub queue_limit: usize,
    pub in_flight_and_queued: usize,
    pub fail_cleanup: bool,
    pub preparation: PreparationMode,
    pub soft_affinity_escape_threshold: Option<usize>,
    pub secondary_instance_id: Option<String>,
}

impl ContractServingAdapter {
    pub fn new(ready_at_tick: u64, queue_limit: usize) -> Self {
        Self {
            ready_at_tick,
            active_generation: 1,
            generation_rotates_at_tick: None,
            queue_limit,
            in_flight_and_queued: 0,
            fail_cleanup: false,
            preparation: PreparationMode::Cold,
            soft_affinity_escape_threshold: None,
            secondary_instance_id: None,
        }
    }

    fn current_generation(&self, tick: u64) -> u64 {
        if let Some((at_tick, new_gen)) = self.generation_rotates_at_tick {
            if tick >= at_tick {
                return new_gen;
            }
        }
        self.active_generation
    }
}

impl ServingAdapter for ContractServingAdapter {
    fn inspect_capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            experiment_owned_resources_only: true,
            registers_production_endpoint: false,
            evicts_unrelated_models: false,
            drops_host_wide_caches: false,
            infers_allocation_authority_from_telemetry: false,
            supports_queue_delay_counter: true,
            supports_gpu_memory_counter: false,
            supports_live_physical_host: false,
        }
    }

    fn prepare_experiment(
        &mut self,
        pin: &ServingPin,
        preparation: PreparationMode,
    ) -> Result<ReadinessSample, String> {
        pin.validate()?;
        self.inspect_capabilities().validate_isolation()?;
        self.preparation = preparation;
        self.in_flight_and_queued = 0;
        let cold_penalty = match preparation {
            PreparationMode::Cold => self.ready_at_tick,
            PreparationMode::DeclaredWarm => 0,
            PreparationMode::Unknown => self.ready_at_tick,
        };
        Ok(ReadinessSample {
            sample_tick: 0,
            service_generation: self.active_generation,
            ready: cold_penalty == 0,
            provenance: ObservationProvenance::ModelListingPriorProbe,
            establishes_current_admission_capacity: false,
        })
    }

    fn observe_service(&self, tick: u64) -> ReadinessSample {
        let ready_tick = match self.preparation {
            PreparationMode::DeclaredWarm => 0,
            PreparationMode::Cold | PreparationMode::Unknown => self.ready_at_tick,
        };
        ReadinessSample {
            sample_tick: tick,
            service_generation: self.current_generation(tick),
            ready: tick >= ready_tick,
            provenance: ObservationProvenance::Instrumented,
            establishes_current_admission_capacity: false,
        }
    }

    fn execute_request(
        &mut self,
        arm: ServingArm,
        req: &FrozenServingRequest,
    ) -> ObservedRequestRecord {
        let obs = self.observe_service(req.arrival_tick);
        let gen = obs.service_generation;

        // Stale generation check: never silently substitute service generation.
        if req.expected_service_generation != gen {
            return ObservedRequestRecord {
                request_id: req.request_id.clone(),
                client_id: req.client_id.clone(),
                outcome: ServingRequestOutcome::Failed,
                admitted: false,
                service_generation_observed: gen,
                queue_delay_ticks: EvidenceValue::Unknown {
                    reason: "rejected on stale service generation before queueing".into(),
                },
                completion_latency_ticks: EvidenceValue::Unknown {
                    reason: "request failed generation check".into(),
                },
                provenance: ObservationProvenance::Instrumented,
                escaped_to_instance: None,
                note: format!(
                    "stale generation: expected {}, observed {}",
                    req.expected_service_generation, gen
                ),
            };
        }

        // Delayed readiness: fixed arm dispatches blindly based on prior listing and hits rejection;
        // capacity-aware arm waits until ready_at_tick if within deadline, else times out.
        if !obs.ready {
            let ready_tick = match self.preparation {
                PreparationMode::DeclaredWarm => 0,
                PreparationMode::Cold | PreparationMode::Unknown => self.ready_at_tick,
            };
            return match arm {
                ServingArm::FixedBaseline => ObservedRequestRecord {
                    request_id: req.request_id.clone(),
                    client_id: req.client_id.clone(),
                    outcome: ServingRequestOutcome::Rejected,
                    admitted: false,
                    service_generation_observed: gen,
                    queue_delay_ticks: EvidenceValue::Unknown {
                        reason: "pre-dispatch rejection while service not ready".into(),
                    },
                    completion_latency_ticks: EvidenceValue::Unknown {
                        reason: "rejected before service ready".into(),
                    },
                    provenance: ObservationProvenance::ModelListingPriorProbe,
                    escaped_to_instance: None,
                    note: "prior probe was not current admission capacity; rejected during delayed readiness".into(),
                },
                ServingArm::CapacityAware => {
                    let wait = ready_tick.saturating_sub(req.arrival_tick);
                    let finish = ready_tick.saturating_add(req.service_ticks);
                    if finish > req.deadline_tick {
                        ObservedRequestRecord {
                            request_id: req.request_id.clone(),
                            client_id: req.client_id.clone(),
                            outcome: ServingRequestOutcome::TimedOut,
                            admitted: false,
                            service_generation_observed: gen,
                            queue_delay_ticks: EvidenceValue::Derived(wait),
                            completion_latency_ticks: EvidenceValue::Unknown {
                                reason: "deadline exceeded while awaiting readiness".into(),
                            },
                            provenance: ObservationProvenance::Instrumented,
                            escaped_to_instance: None,
                            note: "timed out awaiting readiness".into(),
                        }
                    } else if self.in_flight_and_queued >= self.queue_limit {
                        if let (Some(thresh), Some(secondary)) = (
                            self.soft_affinity_escape_threshold,
                            self.secondary_instance_id.as_ref(),
                        ) {
                            if self.in_flight_and_queued >= thresh {
                                return ObservedRequestRecord {
                                    request_id: req.request_id.clone(),
                                    client_id: req.client_id.clone(),
                                    outcome: ServingRequestOutcome::Completed,
                                    admitted: true,
                                    service_generation_observed: gen,
                                    queue_delay_ticks: EvidenceValue::Measured(wait + 1),
                                    completion_latency_ticks: EvidenceValue::Measured(
                                        wait + 1 + req.service_ticks,
                                    ),
                                    provenance: ObservationProvenance::Instrumented,
                                    escaped_to_instance: Some(secondary.clone()),
                                    note: "transfer-free soft-affinity load escape after delayed readiness".into(),
                                };
                            }
                        }
                        ObservedRequestRecord {
                            request_id: req.request_id.clone(),
                            client_id: req.client_id.clone(),
                            outcome: ServingRequestOutcome::Waiting,
                            admitted: false,
                            service_generation_observed: gen,
                            queue_delay_ticks: EvidenceValue::InferredOrDerived(wait),
                            completion_latency_ticks: EvidenceValue::Unknown {
                                reason: "held waiting at full service queue after readiness".into(),
                            },
                            provenance: ObservationProvenance::Inferred,
                            escaped_to_instance: None,
                            note: "queue limit enforced after delayed readiness".into(),
                        }
                    } else {
                        self.in_flight_and_queued += 1;
                        ObservedRequestRecord {
                            request_id: req.request_id.clone(),
                            client_id: req.client_id.clone(),
                            outcome: ServingRequestOutcome::Completed,
                            admitted: true,
                            service_generation_observed: gen,
                            queue_delay_ticks: EvidenceValue::Measured(wait),
                            completion_latency_ticks: EvidenceValue::Measured(
                                wait + req.service_ticks,
                            ),
                            provenance: ObservationProvenance::Instrumented,
                            escaped_to_instance: None,
                            note: "admitted after verified readiness sample".into(),
                        }
                    }
                }
            };
        }

        // Queue saturation & optional transfer-free soft-affinity load escape (Inference #5 / Systems #4).
        if self.in_flight_and_queued >= self.queue_limit {
            if let (Some(thresh), Some(secondary)) = (
                self.soft_affinity_escape_threshold,
                self.secondary_instance_id.as_ref(),
            ) {
                if arm == ServingArm::CapacityAware && self.in_flight_and_queued >= thresh {
                    return ObservedRequestRecord {
                        request_id: req.request_id.clone(),
                        client_id: req.client_id.clone(),
                        outcome: ServingRequestOutcome::Completed,
                        admitted: true,
                        service_generation_observed: gen,
                        queue_delay_ticks: EvidenceValue::Measured(1),
                        completion_latency_ticks: EvidenceValue::Measured(1 + req.service_ticks),
                        provenance: ObservationProvenance::Instrumented,
                        escaped_to_instance: Some(secondary.clone()),
                        note: "transfer-free soft-affinity load escape to eligible peer replica (no RDMA)".into(),
                    };
                }
            }
            return match arm {
                ServingArm::FixedBaseline => ObservedRequestRecord {
                    request_id: req.request_id.clone(),
                    client_id: req.client_id.clone(),
                    outcome: ServingRequestOutcome::Rejected,
                    admitted: false,
                    service_generation_observed: gen,
                    queue_delay_ticks: EvidenceValue::Unknown {
                        reason: "pre-dispatch rejection: service queue full".into(),
                    },
                    completion_latency_ticks: EvidenceValue::Unknown {
                        reason: "rejected by full queue".into(),
                    },
                    provenance: ObservationProvenance::Instrumented,
                    escaped_to_instance: None,
                    note: "full queue pre-dispatch rejection".into(),
                },
                ServingArm::CapacityAware => ObservedRequestRecord {
                    request_id: req.request_id.clone(),
                    client_id: req.client_id.clone(),
                    outcome: ServingRequestOutcome::Waiting,
                    admitted: false,
                    service_generation_observed: gen,
                    queue_delay_ticks: EvidenceValue::InferredOrDerived(0),
                    completion_latency_ticks: EvidenceValue::Unknown {
                        reason: "held in caller waiting queue at full service queue".into(),
                    },
                    provenance: ObservationProvenance::Inferred,
                    escaped_to_instance: None,
                    note: "held waiting rather than issuing guaranteed-reject dispatch".into(),
                },
            };
        }

        self.in_flight_and_queued += 1;
        let queue_delay = if self.in_flight_and_queued > 1 { 1 } else { 0 };
        let total = queue_delay + req.service_ticks;
        if req.arrival_tick + total > req.deadline_tick {
            return ObservedRequestRecord {
                request_id: req.request_id.clone(),
                client_id: req.client_id.clone(),
                outcome: ServingRequestOutcome::Unresolved,
                admitted: true,
                service_generation_observed: gen,
                queue_delay_ticks: EvidenceValue::Measured(queue_delay),
                completion_latency_ticks: EvidenceValue::Unknown {
                    reason: "post-dispatch deadline exceeded; completion state uncertain".into(),
                },
                provenance: ObservationProvenance::Instrumented,
                escaped_to_instance: None,
                note: "post-dispatch uncertain/unresolved outcome (distinct from pre-dispatch rejection)".into(),
            };
        }

        ObservedRequestRecord {
            request_id: req.request_id.clone(),
            client_id: req.client_id.clone(),
            outcome: ServingRequestOutcome::Completed,
            admitted: true,
            service_generation_observed: gen,
            queue_delay_ticks: EvidenceValue::Measured(queue_delay),
            completion_latency_ticks: EvidenceValue::Measured(total),
            provenance: ObservationProvenance::Instrumented,
            escaped_to_instance: None,
            note: "completed inside bounded contract harness".into(),
        }
    }

    fn cleanup(&mut self) -> CleanupStatus {
        self.in_flight_and_queued = 0;
        if self.fail_cleanup {
            CleanupStatus::CleanupFailedRetained
        } else {
            CleanupStatus::CleanedExperimentResources
        }
    }
}

// Helper constructor on EvidenceValue<u64> for inferred/derived queue delay
impl EvidenceValue<u64> {
    #[allow(non_snake_case)]
    fn InferredOrDerived(v: u64) -> Self {
        Self::Derived(v)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServingPopulation {
    pub planned: usize,
    pub admitted: usize,
    pub completed: usize,
    pub rejected: usize,
    pub waiting: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub unresolved: usize,
}

impl ServingPopulation {
    pub fn from_records(records: &[ObservedRequestRecord]) -> Self {
        let mut p = Self {
            planned: records.len(),
            ..Self::default()
        };
        for r in records {
            if r.admitted {
                p.admitted += 1;
            }
            match r.outcome {
                ServingRequestOutcome::Completed => p.completed += 1,
                ServingRequestOutcome::Rejected => p.rejected += 1,
                ServingRequestOutcome::Waiting => p.waiting += 1,
                ServingRequestOutcome::Failed => p.failed += 1,
                ServingRequestOutcome::TimedOut => p.timed_out += 1,
                ServingRequestOutcome::Unresolved => p.unresolved += 1,
            }
        }
        p
    }

    pub fn conserved(&self) -> bool {
        self.planned
            == self.completed
                + self.rejected
                + self.waiting
                + self.failed
                + self.timed_out
                + self.unresolved
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("planned", JsonValue::UInt(self.planned as u64)),
            ("admitted", JsonValue::UInt(self.admitted as u64)),
            ("completed", JsonValue::UInt(self.completed as u64)),
            ("rejected", JsonValue::UInt(self.rejected as u64)),
            ("waiting", JsonValue::UInt(self.waiting as u64)),
            ("failed", JsonValue::UInt(self.failed as u64)),
            ("timed_out", JsonValue::UInt(self.timed_out as u64)),
            ("unresolved", JsonValue::UInt(self.unresolved as u64)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServingScenarioTrial {
    pub scenario_name: String,
    pub pair_order: String,
    pub preparation: PreparationMode,
    pub arm: ServingArm,
    pub evidence_class: EvidenceClass,
    pub initial_probe: ReadinessSample,
    pub population: ServingPopulation,
    pub gpu_memory_counter: EvidenceValue<u64>,
    pub wall_clock_tasks_per_sec: EvidenceValue<u64>,
    pub cleanup_status: CleanupStatus,
    pub requests: Vec<ObservedRequestRecord>,
}

impl ServingScenarioTrial {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("scenario_name", JsonValue::str(&self.scenario_name)),
            ("pair_order", JsonValue::str(&self.pair_order)),
            ("preparation", JsonValue::str(self.preparation.as_str())),
            ("arm", JsonValue::str(self.arm.as_str())),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            ("initial_probe", self.initial_probe.to_json()),
            ("population", self.population.to_json()),
            ("gpu_memory_counter", self.gpu_memory_counter.to_json()),
            (
                "wall_clock_tasks_per_sec",
                self.wall_clock_tasks_per_sec.to_json(),
            ),
            (
                "cleanup_status",
                JsonValue::str(self.cleanup_status.as_str()),
            ),
            (
                "requests",
                JsonValue::Array(
                    self.requests
                        .iter()
                        .map(ObservedRequestRecord::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalRuntimeGateRecord {
    pub evidence_class: EvidenceClass,
    pub owner_dependencies: Vec<String>,
    pub status_reason: String,
}

impl PhysicalRuntimeGateRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "owner_dependencies",
                JsonValue::Array(self.owner_dependencies.iter().map(JsonValue::str).collect()),
            ),
            ("status_reason", JsonValue::str(&self.status_reason)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServingFixtureSuiteReport {
    pub pin: ServingPin,
    pub capabilities: AdapterCapabilities,
    pub trials: Vec<ServingScenarioTrial>,
    pub physical_runtime_gate: PhysicalRuntimeGateRecord,
    pub outcome: ComparativeOutcome,
    pub scoped_conclusion: String,
}

fn frozen_two_client_demand(expected_gen: u64, deadline_tick: u64) -> Vec<FrozenServingRequest> {
    vec![
        FrozenServingRequest {
            request_id: "req-c1-0".into(),
            client_id: "cpu-client-1".into(),
            arrival_tick: 0,
            expected_service_generation: expected_gen,
            service_ticks: 3,
            deadline_tick,
            preferred_instance: Some("svc-primary".into()),
        },
        FrozenServingRequest {
            request_id: "req-c2-0".into(),
            client_id: "cpu-client-2".into(),
            arrival_tick: 0,
            expected_service_generation: expected_gen,
            service_ticks: 3,
            deadline_tick,
            preferred_instance: Some("svc-primary".into()),
        },
        FrozenServingRequest {
            request_id: "req-c1-1".into(),
            client_id: "cpu-client-1".into(),
            arrival_tick: 2,
            expected_service_generation: expected_gen,
            service_ticks: 3,
            deadline_tick,
            preferred_instance: Some("svc-primary".into()),
        },
        FrozenServingRequest {
            request_id: "req-c2-1".into(),
            client_id: "cpu-client-2".into(),
            arrival_tick: 2,
            expected_service_generation: expected_gen,
            service_ticks: 3,
            deadline_tick,
            preferred_instance: Some("svc-primary".into()),
        },
    ]
}

fn run_single_trial(
    scenario_name: &str,
    pair_order: &str,
    pin: &ServingPin,
    preparation: PreparationMode,
    arm: ServingArm,
    adapter: &mut ContractServingAdapter,
    demand: &[FrozenServingRequest],
) -> Result<ServingScenarioTrial, String> {
    let initial_probe = adapter.prepare_experiment(pin, preparation)?;
    let mut records = Vec::with_capacity(demand.len());
    for req in demand {
        records.push(adapter.execute_request(arm, req));
    }
    let cleanup_status = adapter.cleanup();
    let population = ServingPopulation::from_records(&records);
    if !population.conserved() {
        return Err("serving trial failed population conservation".into());
    }
    Ok(ServingScenarioTrial {
        scenario_name: scenario_name.into(),
        pair_order: pair_order.into(),
        preparation,
        arm,
        evidence_class: EvidenceClass::BoundedContractHarness,
        initial_probe,
        population,
        gpu_memory_counter: EvidenceValue::Unsupported {
            reason: "device-free contract harness has no GPU counter".into(),
        },
        wall_clock_tasks_per_sec: EvidenceValue::Unsupported {
            reason: "synthetic logical ticks never convert to wall-clock tasks/second".into(),
        },
        cleanup_status,
        requests: records,
    })
}

/// Execute the full Issue #1 bounded contract suite covering:
/// 1. Two-client contention (paired AB / BA counterbalanced, Cold vs DeclaredWarm)
/// 2. Delayed readiness (prior probe != current admission capacity)
/// 3. Full queue saturation (pre-dispatch rejection vs caller waiting)
/// 4. Stale service generation mid-trial
/// 5. Cleanup failure retained explicitly
/// 6. Transfer-free soft-affinity / load-escape (Inference #5 / Systems #4, no RDMA)
///
/// Plus explicit `unavailable_external_runtime` physical gate record.
pub fn run_serving_fixture_suite() -> Result<ServingFixtureSuiteReport, String> {
    let pin = ServingPin {
        model_id: "pinned-contract-model-v1".into(),
        config_id: "two-client-shared-serving-config-v1".into(),
        backend_id: "contract-harness-backend-v1".into(),
        adapter_id: "systems-lab-disposable-adapter-v1".into(),
        hardware_cohort_id: "device-free-contract-harness".into(),
        service_protocol_contract: "inference-lab#7-common-serving-v1-contract".into(),
        lifecycle_source_contract: "inference-lab#11-lifecycle-readiness-v1-contract".into(),
        limits: EffectiveLimits {
            worker_limit: 2,
            service_limit: 1,
            queue_limit: 2,
            max_attempts: 4,
            deadline_ticks: 16,
            output_byte_limit: 4096,
            event_trace_limit: 128,
        },
    };
    pin.validate()?;

    let probe_adapter = ContractServingAdapter::new(0, 2);
    let capabilities = probe_adapter.inspect_capabilities();
    capabilities.validate_isolation()?;

    let mut trials = Vec::new();
    let demand = frozen_two_client_demand(1, 16);

    // 1. Two clients contending on one service — counterbalanced paired trials (Cold & Warm)
    for (pair_order, arms) in [
        ("AB", [ServingArm::FixedBaseline, ServingArm::CapacityAware]),
        ("BA", [ServingArm::CapacityAware, ServingArm::FixedBaseline]),
    ] {
        for prep in [PreparationMode::Cold, PreparationMode::DeclaredWarm] {
            for arm in arms {
                let mut adapter = ContractServingAdapter::new(2, 2);
                trials.push(run_single_trial(
                    "two-clients-one-service",
                    pair_order,
                    &pin,
                    prep,
                    arm,
                    &mut adapter,
                    &demand,
                )?);
            }
        }
    }

    // 2. Delayed readiness (ready at tick 4; prior listing at tick 0 is not admission capacity)
    for arm in [ServingArm::FixedBaseline, ServingArm::CapacityAware] {
        let mut adapter = ContractServingAdapter::new(4, 4);
        trials.push(run_single_trial(
            "delayed-readiness",
            "AB",
            &pin,
            PreparationMode::Cold,
            arm,
            &mut adapter,
            &demand,
        )?);
    }

    // 3. Full queue (queue_limit = 1 with 4 contending requests)
    for arm in [ServingArm::FixedBaseline, ServingArm::CapacityAware] {
        let mut adapter = ContractServingAdapter::new(0, 1);
        trials.push(run_single_trial(
            "full-queue",
            "AB",
            &pin,
            PreparationMode::DeclaredWarm,
            arm,
            &mut adapter,
            &demand,
        )?);
    }

    // 4. Stale service generation (generation rotates 1 -> 2 at tick 2)
    for arm in [ServingArm::FixedBaseline, ServingArm::CapacityAware] {
        let mut adapter = ContractServingAdapter::new(0, 4);
        adapter.generation_rotates_at_tick = Some((2, 2));
        trials.push(run_single_trial(
            "stale-generation",
            "AB",
            &pin,
            PreparationMode::DeclaredWarm,
            arm,
            &mut adapter,
            &demand,
        )?);
    }

    // 5. Cleanup failure (retained explicitly without hiding request outcomes)
    {
        let mut adapter = ContractServingAdapter::new(0, 4);
        adapter.fail_cleanup = true;
        trials.push(run_single_trial(
            "cleanup-failure",
            "single",
            &pin,
            PreparationMode::DeclaredWarm,
            ServingArm::CapacityAware,
            &mut adapter,
            &demand,
        )?);
    }

    // 6. Transfer-free soft-affinity / load-escape (Inference #5 / Systems #4, zero RDMA)
    for arm in [ServingArm::FixedBaseline, ServingArm::CapacityAware] {
        let mut adapter = ContractServingAdapter::new(0, 2);
        adapter.soft_affinity_escape_threshold = Some(2);
        adapter.secondary_instance_id = Some("svc-escape-peer".into());
        trials.push(run_single_trial(
            "soft-affinity-load-escape-transfer-free",
            "AB",
            &pin,
            PreparationMode::DeclaredWarm,
            arm,
            &mut adapter,
            &demand,
        )?);
    }

    // 7. Tight-deadline post-dispatch unresolved control
    {
        let tight_demand = frozen_two_client_demand(1, 2);
        let mut adapter = ContractServingAdapter::new(0, 4);
        trials.push(run_single_trial(
            "post-dispatch-unresolved-control",
            "single",
            &pin,
            PreparationMode::DeclaredWarm,
            ServingArm::FixedBaseline,
            &mut adapter,
            &tight_demand,
        )?);
    }

    let physical_runtime_gate = PhysicalRuntimeGateRecord {
        evidence_class: EvidenceClass::UnavailableExternalRuntime,
        owner_dependencies: vec![
            "inference-lab#7 (common serving protocol)".into(),
            "inference-lab#11 (lifecycle/readiness measurement)".into(),
            "spark-nixos#4 (hardware/disposable execution adapter)".into(),
            "kiln#49 (production assembly qualification)".into(),
        ],
        status_reason: "No physical Spark NixOS disposable serving host or Inference Lab runtime is attached in this local workspace; device-free contract evidence is kept strictly separate from physical execution.".into(),
    };

    Ok(ServingFixtureSuiteReport {
        pin,
        capabilities,
        trials,
        physical_runtime_gate,
        outcome: ComparativeOutcome::Inconclusive,
        scoped_conclusion: "Contract harness demonstrates capacity-aware arm avoids delayed-readiness and full-queue pre-dispatch rejections and exercises transfer-free soft-affinity escape, while stale generations and cleanup failures remain retained. Physical performance remains Inconclusive/Unsupported until Spark NixOS and Inference Lab live hosts are qualified.".into(),
    })
}

impl ServingFixtureSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "schema",
                JsonValue::str("systems-lab.issue1.serving-fixture.v1"),
            ),
            (
                "evidence_class",
                JsonValue::str(EvidenceClass::BoundedContractHarness.as_str()),
            ),
            ("pin", self.pin.to_json()),
            ("capabilities", self.capabilities.to_json()),
            (
                "trials",
                JsonValue::Array(
                    self.trials
                        .iter()
                        .map(ServingScenarioTrial::to_json)
                        .collect(),
                ),
            ),
            (
                "physical_runtime_gate",
                self.physical_runtime_gate.to_json(),
            ),
            ("outcome", JsonValue::str(self.outcome.as_str())),
            ("scoped_conclusion", JsonValue::str(&self.scoped_conclusion)),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #1: Controlled Two-Client Shared-Serving Fixture Report\n\n\
             - **Device-free evidence class**: `bounded_contract_harness`\n\
             - **Physical runtime gate**: `unavailable_external_runtime` (kept strictly separate)\n\
             - **Wall-clock throughput**: `unsupported` (logical ticks never become tasks/second)\n\
             - **Scoped outcome**: `inconclusive` (physical host qualification pending)\n\n\
             | Scenario | Order | Prep | Arm | Planned | Completed | Rejected | Waiting | Failed | TimedOut | Unresolved | Cleanup |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for t in &self.trials {
            let p = &t.population;
            out.push_str(&format!(
                "| `{}` | {} | `{}` | `{}` | {} | {} | {} | {} | {} | {} | {} | `{}` |\n",
                t.scenario_name,
                t.pair_order,
                t.preparation.as_str(),
                t.arm.as_str(),
                p.planned,
                p.completed,
                p.rejected,
                p.waiting,
                p.failed,
                p.timed_out,
                p.unresolved,
                t.cleanup_status.as_str()
            ));
        }
        out.push('\n');
        out.push_str(&self.scoped_conclusion);
        out.push('\n');
        out
    }
}
