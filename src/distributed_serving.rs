//! Issue #8: Compare replicated serving against ggml RPC and tensor-parallel
//! execution under matched workloads, including explicit transport proof / TCP
//! fallback, Qwen3.8-27B vs 2.4T-A95B byte-unit capacity feasibility separation,
//! NVIDIA Spark TP2 Edge-LLM vs TP3 Hyperflare cohorts, and the two-Spark
//! topology-vs-4bit-attention-quantization isolation arm.

use std::fmt::Write as FmtWrite;

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;
use crate::lifecycle_accounting::{
    partition_exclusive_lifecycle, ExclusiveCategory, ExclusivePartitionReport, MeasuredEntityKind,
    RawLifecycleInterval,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NegotiatedTransport {
    LocalSingleHost,
    Tcp,
    RdmaRoceVerified {
        proof_id: String,
        small_msg_latency_check_instrument: String,
    },
    TcpFallbackFromRdma {
        requested: String,
        fallback_reason: String,
    },
    Unsupported {
        reason: String,
    },
}

impl NegotiatedTransport {
    pub fn label(&self) -> &'static str {
        match self {
            Self::LocalSingleHost => "local_single_host",
            Self::Tcp => "tcp",
            Self::RdmaRoceVerified { .. } => "rdma_roce_verified",
            Self::TcpFallbackFromRdma { .. } => "tcp_fallback_from_rdma",
            Self::Unsupported { .. } => "unsupported",
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::LocalSingleHost => {
                JsonValue::object([("kind", JsonValue::str("local_single_host"))])
            }
            Self::Tcp => JsonValue::object([("kind", JsonValue::str("tcp"))]),
            Self::RdmaRoceVerified {
                proof_id,
                small_msg_latency_check_instrument,
            } => JsonValue::object([
                ("kind", JsonValue::str("rdma_roce_verified")),
                ("proof_id", JsonValue::str(proof_id)),
                (
                    "small_msg_latency_check_instrument",
                    JsonValue::str(small_msg_latency_check_instrument),
                ),
            ]),
            Self::TcpFallbackFromRdma {
                requested,
                fallback_reason,
            } => JsonValue::object([
                ("kind", JsonValue::str("tcp_fallback_from_rdma")),
                ("requested", JsonValue::str(requested)),
                ("fallback_reason", JsonValue::str(fallback_reason)),
            ]),
            Self::Unsupported { reason } => JsonValue::object([
                ("kind", JsonValue::str("unsupported")),
                ("reason", JsonValue::str(reason)),
            ]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServingTopologyArm {
    pub arm_id: String,
    pub cohort_group: String,
    pub model_id: String,
    pub tokenizer_id: String,
    pub quantization: String,
    pub backend_id: String,
    pub node_count: usize,
    pub partition_layout: String,
    pub trusted_isolated_network_only: bool,
    pub experimental_rpc_security_boundary_noted: bool,
    pub claimed_rdma: bool,
    pub negotiated_transport: NegotiatedTransport,
    pub planned_requests: usize,
    pub accepted_parity_ok: usize,
    pub accepted_parity_mismatch: usize,
    pub failed_requests: usize,
    pub rejected_requests: usize,
    pub unfinished_requests: usize,
    pub network_bytes_observed: EvidenceValue<u64>,
    pub per_rank_memory_bytes: EvidenceValue<u64>,
    pub first_token_latency_ms: EvidenceValue<u64>,
    pub prefill_tok_per_sec: EvidenceValue<u64>,
    pub decode_tok_per_sec: EvidenceValue<u64>,
    pub small_msg_rdma_lat_ns: EvidenceValue<u64>,
    pub concurrency: usize,
    pub synthetic_queueing_ticks: u64,
    pub synthetic_service_ticks: u64,
    pub exclusive_lifecycle: ExclusivePartitionReport,
    pub evidence_class: EvidenceClass,
}

impl ServingTopologyArm {
    pub fn requests_conserved(&self) -> bool {
        self.accepted_parity_ok
            + self.accepted_parity_mismatch
            + self.failed_requests
            + self.rejected_requests
            + self.unfinished_requests
            == self.planned_requests
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.requests_conserved() {
            return Err(format!(
                "arm {} violated request population conservation",
                self.arm_id
            ));
        }
        if !self.trusted_isolated_network_only {
            return Err(format!(
                "arm {} violates isolated trusted networking requirement",
                self.arm_id
            ));
        }
        // RDMA result ONLY labeled RDMA with observed transport proof; TCP fallback must be explicit.
        if self.claimed_rdma {
            match &self.negotiated_transport {
                NegotiatedTransport::RdmaRoceVerified { proof_id, .. } if !proof_id.is_empty() => {}
                _ => {
                    return Err(format!(
                        "arm {} claimed RDMA without observed transport proof",
                        self.arm_id
                    ));
                }
            }
        }
        if !self.evidence_class.permits_physical_throughput_claim()
            && (!self.prefill_tok_per_sec.is_unknown_or_unsupported()
                || !self.decode_tok_per_sec.is_unknown_or_unsupported())
        {
            return Err(format!(
                "arm {} fabricated physical tok/s in non-live evidence class",
                self.arm_id
            ));
        }
        if !self.exclusive_lifecycle.conservation_verified {
            return Err(format!(
                "arm {} failed exclusive lifecycle elapsed-time conservation",
                self.arm_id
            ));
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("arm_id", JsonValue::str(&self.arm_id)),
            ("cohort_group", JsonValue::str(&self.cohort_group)),
            ("model_id", JsonValue::str(&self.model_id)),
            ("tokenizer_id", JsonValue::str(&self.tokenizer_id)),
            ("quantization", JsonValue::str(&self.quantization)),
            ("backend_id", JsonValue::str(&self.backend_id)),
            ("node_count", JsonValue::UInt(self.node_count as u64)),
            ("partition_layout", JsonValue::str(&self.partition_layout)),
            (
                "trusted_isolated_network_only",
                JsonValue::Bool(self.trusted_isolated_network_only),
            ),
            (
                "experimental_rpc_security_boundary_noted",
                JsonValue::Bool(self.experimental_rpc_security_boundary_noted),
            ),
            ("claimed_rdma", JsonValue::Bool(self.claimed_rdma)),
            ("negotiated_transport", self.negotiated_transport.to_json()),
            (
                "planned_requests",
                JsonValue::UInt(self.planned_requests as u64),
            ),
            (
                "accepted_parity_ok",
                JsonValue::UInt(self.accepted_parity_ok as u64),
            ),
            (
                "accepted_parity_mismatch",
                JsonValue::UInt(self.accepted_parity_mismatch as u64),
            ),
            (
                "failed_requests",
                JsonValue::UInt(self.failed_requests as u64),
            ),
            (
                "rejected_requests",
                JsonValue::UInt(self.rejected_requests as u64),
            ),
            (
                "unfinished_requests",
                JsonValue::UInt(self.unfinished_requests as u64),
            ),
            (
                "requests_conserved",
                JsonValue::Bool(self.requests_conserved()),
            ),
            (
                "network_bytes_observed",
                self.network_bytes_observed.to_json(),
            ),
            (
                "per_rank_memory_bytes",
                self.per_rank_memory_bytes.to_json(),
            ),
            (
                "first_token_latency_ms",
                self.first_token_latency_ms.to_json(),
            ),
            ("prefill_tok_per_sec", self.prefill_tok_per_sec.to_json()),
            ("decode_tok_per_sec", self.decode_tok_per_sec.to_json()),
            (
                "small_msg_rdma_lat_ns",
                self.small_msg_rdma_lat_ns.to_json(),
            ),
            ("concurrency", JsonValue::UInt(self.concurrency as u64)),
            (
                "synthetic_queueing_ticks",
                JsonValue::UInt(self.synthetic_queueing_ticks),
            ),
            (
                "synthetic_service_ticks",
                JsonValue::UInt(self.synthetic_service_ticks),
            ),
            ("exclusive_lifecycle", self.exclusive_lifecycle.to_json()),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Optional Qwen3.8-2.4T-A95B Capacity & Partition Feasibility Stage
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeasibilityStageStatus {
    SourceCompatibilityOnly,
    CalculatedFeasibilityNoGo,
    CalculatedFeasibilityCandidate,
    ExecutedRunVerified,
    MeasuredTaskUtility,
}

impl FeasibilityStageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SourceCompatibilityOnly => "source_compatibility_only",
            Self::CalculatedFeasibilityNoGo => "calculated_feasibility_no_go",
            Self::CalculatedFeasibilityCandidate => "calculated_feasibility_candidate",
            Self::ExecutedRunVerified => "executed_run_verified",
            Self::MeasuredTaskUtility => "measured_task_utility",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeMemoryBudgetPlan {
    pub node_id: String,
    pub vendor_backend: String,
    pub nominal_memory_bytes: u64,
    pub os_and_runtime_headroom_bytes: u64,
    pub kv_cache_and_workspace_bytes: u64,
    pub usable_for_weights_bytes: u64,
}

impl NodeMemoryBudgetPlan {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("node_id", JsonValue::str(&self.node_id)),
            ("vendor_backend", JsonValue::str(&self.vendor_backend)),
            (
                "nominal_memory_bytes",
                JsonValue::UInt(self.nominal_memory_bytes),
            ),
            (
                "os_and_runtime_headroom_bytes",
                JsonValue::UInt(self.os_and_runtime_headroom_bytes),
            ),
            (
                "kv_cache_and_workspace_bytes",
                JsonValue::UInt(self.kv_cache_and_workspace_bytes),
            ),
            (
                "usable_for_weights_bytes",
                JsonValue::UInt(self.usable_for_weights_bytes),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargeModelCapacityFeasibility {
    pub case_id: String,
    pub model_id: String,
    pub active_params_note: String,
    pub quant_artifact_pin: String,
    pub runtime_branch_pin: String,
    pub stored_artifact_bytes: u64,
    pub required_runtime_ram_bytes: u64,
    pub nodes: Vec<NodeMemoryBudgetPlan>,
    pub nominal_sum_bytes: u64,
    pub usable_weight_sum_bytes: u64,
    pub unified_coherent_pool_established: bool,
    pub cross_vendor_support_established: bool,
    pub separate_from_same_model_27b_comparison: bool,
    pub stage_status: FeasibilityStageStatus,
    pub blocker_reason: String,
}

impl LargeModelCapacityFeasibility {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("model_id", JsonValue::str(&self.model_id)),
            (
                "active_params_note",
                JsonValue::str(&self.active_params_note),
            ),
            (
                "quant_artifact_pin",
                JsonValue::str(&self.quant_artifact_pin),
            ),
            (
                "runtime_branch_pin",
                JsonValue::str(&self.runtime_branch_pin),
            ),
            (
                "stored_artifact_bytes",
                JsonValue::UInt(self.stored_artifact_bytes),
            ),
            (
                "required_runtime_ram_bytes",
                JsonValue::UInt(self.required_runtime_ram_bytes),
            ),
            ("nominal_sum_bytes", JsonValue::UInt(self.nominal_sum_bytes)),
            (
                "usable_weight_sum_bytes",
                JsonValue::UInt(self.usable_weight_sum_bytes),
            ),
            (
                "unified_coherent_pool_established",
                JsonValue::Bool(self.unified_coherent_pool_established),
            ),
            (
                "cross_vendor_support_established",
                JsonValue::Bool(self.cross_vendor_support_established),
            ),
            (
                "separate_from_same_model_27b_comparison",
                JsonValue::Bool(self.separate_from_same_model_27b_comparison),
            ),
            ("stage_status", JsonValue::str(self.stage_status.as_str())),
            ("blocker_reason", JsonValue::str(&self.blocker_reason)),
            (
                "nodes",
                JsonValue::Array(
                    self.nodes
                        .iter()
                        .map(NodeMemoryBudgetPlan::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// NVIDIA Spark Engine Cohort Preflight (TP2 Edge-LLM vs TP3 Hyperflare)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparkEnginePreflightCheck {
    pub engine_cohort_id: String,
    pub node_count: usize,
    pub requested_features: Vec<String>,
    pub nixos_qualified: bool,
    pub shared_model_available: bool,
    pub supported: bool,
    pub rejection_reason: Option<String>,
}

pub fn preflight_spark_engine_cohort(
    engine_cohort_id: &str,
    node_count: usize,
    requested_features: &[&str],
    nixos_qualified: bool,
    shared_model_available: bool,
) -> SparkEnginePreflightCheck {
    let mut reasons = Vec::new();
    if engine_cohort_id.contains("edge-llm") && node_count >= 2 {
        for feat in requested_features {
            if *feat == "speculative_decoding" || *feat == "context_reuse" {
                reasons.push(format!("upstream Edge-LLM TP unsupported feature: {feat}"));
            }
        }
    }
    if !nixos_qualified {
        reasons.push("DGX Spark vendor stack smoke does not qualify NixOS deployment".to_string());
    }
    if !shared_model_available {
        reasons.push(
            "no shared supported model across arms; report separate feasibility cohorts rather than engine-speed ranking".to_string(),
        );
    }
    let supported = reasons.is_empty();
    SparkEnginePreflightCheck {
        engine_cohort_id: engine_cohort_id.into(),
        node_count,
        requested_features: requested_features
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        nixos_qualified,
        shared_model_available,
        supported,
        rejection_reason: (!supported).then(|| reasons.join("; ")),
    }
}

impl SparkEnginePreflightCheck {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("engine_cohort_id", JsonValue::str(&self.engine_cohort_id)),
            ("node_count", JsonValue::UInt(self.node_count as u64)),
            (
                "requested_features",
                JsonValue::Array(self.requested_features.iter().map(JsonValue::str).collect()),
            ),
            ("nixos_qualified", JsonValue::Bool(self.nixos_qualified)),
            (
                "shared_model_available",
                JsonValue::Bool(self.shared_model_available),
            ),
            ("supported", JsonValue::Bool(self.supported)),
            (
                "rejection_reason",
                JsonValue::opt_str(self.rejection_reason.as_deref()),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Two-Spark Topology vs Quantization Isolation Row (#8 Comment)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoSparkIsolationRow {
    pub row_id: String,
    pub changed_factor: String,
    pub model_and_weights: String,
    pub attention_quantization: String,
    pub node_count: usize,
    pub topology: String,
    pub context_tiers_declared: Vec<String>,
    pub one_m_context_claimed: bool,
    pub negotiated_transport: NegotiatedTransport,
    pub small_msg_check: EvidenceValue<u64>,
    pub prefill_tok_per_sec: EvidenceValue<u64>,
    pub decode_tok_per_sec: EvidenceValue<u64>,
    pub first_token_latency_ms: EvidenceValue<u64>,
    pub accepted_output_parity: String,
    pub evidence_class: EvidenceClass,
}

impl TwoSparkIsolationRow {
    pub fn validate(&self) -> Result<(), String> {
        if self.row_id.is_empty()
            || self.model_and_weights.is_empty()
            || self.attention_quantization.is_empty()
            || self.node_count == 0
            || self.context_tiers_declared.is_empty()
        {
            return Err(format!(
                "two-spark row {} missing required pinned cohort fields",
                self.row_id
            ));
        }
        if !self.evidence_class.permits_physical_throughput_claim() {
            if !self.prefill_tok_per_sec.is_unknown_or_unsupported()
                || !self.decode_tok_per_sec.is_unknown_or_unsupported()
                || !self.first_token_latency_ms.is_unknown_or_unsupported()
            {
                return Err(format!(
                    "two-spark row {} fabricated physical throughput/latency in non-live class",
                    self.row_id
                ));
            }
            if self.one_m_context_claimed {
                return Err(format!(
                    "two-spark row {} claimed 1M context without live pinned memory verification",
                    self.row_id
                ));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("row_id", JsonValue::str(&self.row_id)),
            ("changed_factor", JsonValue::str(&self.changed_factor)),
            ("model_and_weights", JsonValue::str(&self.model_and_weights)),
            (
                "attention_quantization",
                JsonValue::str(&self.attention_quantization),
            ),
            ("node_count", JsonValue::UInt(self.node_count as u64)),
            ("topology", JsonValue::str(&self.topology)),
            (
                "context_tiers_declared",
                JsonValue::Array(
                    self.context_tiers_declared
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "one_m_context_claimed",
                JsonValue::Bool(self.one_m_context_claimed),
            ),
            ("negotiated_transport", self.negotiated_transport.to_json()),
            ("small_msg_check", self.small_msg_check.to_json()),
            ("prefill_tok_per_sec", self.prefill_tok_per_sec.to_json()),
            ("decode_tok_per_sec", self.decode_tok_per_sec.to_json()),
            (
                "first_token_latency_ms",
                self.first_token_latency_ms.to_json(),
            ),
            (
                "accepted_output_parity",
                JsonValue::str(&self.accepted_output_parity),
            ),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributedServingSuiteReport {
    pub evidence_class: EvidenceClass,
    pub external_live_runtime: EvidenceClass,
    pub matched_27b_arms: Vec<ServingTopologyArm>,
    pub unverified_rdma_claim_rejected: bool,
    pub untrusted_network_rejected: bool,
    pub qwen_24t_feasibility: Vec<LargeModelCapacityFeasibility>,
    pub spark_engine_preflights: Vec<SparkEnginePreflightCheck>,
    pub two_spark_isolation_matrix: Vec<TwoSparkIsolationRow>,
    pub non_goals_note: String,
    pub authority_disclaimer: String,
}

fn make_arm_partition(
    arm_id: &str,
    prep: u64,
    exec: u64,
    chk: u64,
    cln: u64,
) -> Result<ExclusivePartitionReport, String> {
    let end = prep + exec + chk + cln;
    partition_exclusive_lifecycle(
        &format!("dist-serving-{arm_id}"),
        EvidenceClass::BoundedContractHarness,
        MeasuredEntityKind::Deployment,
        arm_id,
        "logical_ticks",
        0,
        end,
        &[
            RawLifecycleInterval {
                observation_id: "p1".into(),
                source_owner: "inference-lab".into(),
                entity_id: arm_id.into(),
                deployment_generation: format!("gen-{arm_id}"),
                category: ExclusiveCategory::Preparation,
                start_tick: Some(0),
                end_tick: Some(prep),
                shared_deployment_work: true,
                retry_or_cancelled: false,
                activity_label: "prep_cold_load_compile".into(),
                outcome_label: "ready".into(),
            },
            RawLifecycleInterval {
                observation_id: "p2".into(),
                source_owner: "inference-lab".into(),
                entity_id: arm_id.into(),
                deployment_generation: format!("gen-{arm_id}"),
                category: ExclusiveCategory::Execution,
                start_tick: Some(prep),
                end_tick: Some(prep + exec),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "exec_corpus_serving".into(),
                outcome_label: "completed".into(),
            },
            RawLifecycleInterval {
                observation_id: "p3".into(),
                source_owner: "systems-lab".into(),
                entity_id: arm_id.into(),
                deployment_generation: format!("gen-{arm_id}"),
                category: ExclusiveCategory::Checking,
                start_tick: Some(prep + exec),
                end_tick: Some(prep + exec + chk),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "verify_output_parity".into(),
                outcome_label: "checked".into(),
            },
            RawLifecycleInterval {
                observation_id: "p4".into(),
                source_owner: "systems-lab".into(),
                entity_id: arm_id.into(),
                deployment_generation: format!("gen-{arm_id}"),
                category: ExclusiveCategory::Cleanup,
                start_tick: Some(prep + exec + chk),
                end_tick: Some(end),
                shared_deployment_work: false,
                retry_or_cancelled: false,
                activity_label: "cleanup_ranks".into(),
                outcome_label: "released".into(),
            },
        ],
    )
}

pub fn run_distributed_serving_suite() -> Result<DistributedServingSuiteReport, String> {
    let model = "Qwen3.8-27B-Q4_K_M-pinned-v1";
    let tok = "qwen3.8-tokenizer-pinned-sha256-v1";
    let quant = "Q4_K_M-matched";

    let matched_27b_arms = vec![
        ServingTopologyArm {
            arm_id: "single-host-baseline".into(),
            cohort_group: "same-model-qwen3.8-27b".into(),
            model_id: model.into(),
            tokenizer_id: tok.into(),
            quantization: quant.into(),
            backend_id: "llama.cpp-61dbf492-local".into(),
            node_count: 1,
            partition_layout: "single-rank-full-model".into(),
            trusted_isolated_network_only: true,
            experimental_rpc_security_boundary_noted: true,
            claimed_rdma: false,
            negotiated_transport: NegotiatedTransport::LocalSingleHost,
            planned_requests: 12,
            accepted_parity_ok: 11,
            accepted_parity_mismatch: 0,
            failed_requests: 1,
            rejected_requests: 0,
            unfinished_requests: 0,
            network_bytes_observed: EvidenceValue::Unsupported {
                reason: "no inter-node collective transport on single-host/independent-replica arm"
                    .into(),
            },
            per_rank_memory_bytes: EvidenceValue::Unknown {
                reason: "device-free harness has no physical VRAM/RAM probe".into(),
            },
            first_token_latency_ms: EvidenceValue::Unsupported {
                reason: "contract harness reports synthetic ticks only, not live ms".into(),
            },
            prefill_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host and named instrument".into(),
            },
            decode_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host and named instrument".into(),
            },
            small_msg_rdma_lat_ns: EvidenceValue::Unsupported {
                reason: "single-host arm uses no inter-node RDMA link".into(),
            },
            concurrency: 2,
            synthetic_queueing_ticks: 8,
            synthetic_service_ticks: 36,
            exclusive_lifecycle: make_arm_partition("single-host-baseline", 6, 36, 4, 2)?,
            evidence_class: EvidenceClass::BoundedContractHarness,
        },
        ServingTopologyArm {
            arm_id: "independent-replicas-2x".into(),
            cohort_group: "same-model-qwen3.8-27b".into(),
            model_id: model.into(),
            tokenizer_id: tok.into(),
            quantization: quant.into(),
            backend_id: "llama.cpp-61dbf492-replica-2x".into(),
            node_count: 2,
            partition_layout: "2x-independent-full-replicas".into(),
            trusted_isolated_network_only: true,
            experimental_rpc_security_boundary_noted: true,
            claimed_rdma: false,
            negotiated_transport: NegotiatedTransport::LocalSingleHost,
            planned_requests: 12,
            accepted_parity_ok: 12,
            accepted_parity_mismatch: 0,
            failed_requests: 0,
            rejected_requests: 0,
            unfinished_requests: 0,
            network_bytes_observed: EvidenceValue::Unsupported {
                reason: "no inter-node collective transport on single-host/independent-replica arm"
                    .into(),
            },
            per_rank_memory_bytes: EvidenceValue::Unknown {
                reason: "device-free harness has no physical VRAM/RAM probe".into(),
            },
            first_token_latency_ms: EvidenceValue::Unsupported {
                reason: "contract harness reports synthetic ticks only".into(),
            },
            prefill_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host".into(),
            },
            decode_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host".into(),
            },
            small_msg_rdma_lat_ns: EvidenceValue::Unsupported {
                reason: "independent replicas require no collective RDMA link".into(),
            },
            concurrency: 2,
            synthetic_queueing_ticks: 2,
            synthetic_service_ticks: 20,
            exclusive_lifecycle: make_arm_partition("independent-replicas-2x", 6, 20, 4, 2)?,
            evidence_class: EvidenceClass::BoundedContractHarness,
        },
        ServingTopologyArm {
            arm_id: "ggml-rpc-tcp".into(),
            cohort_group: "same-model-qwen3.8-27b".into(),
            model_id: model.into(),
            tokenizer_id: tok.into(),
            quantization: quant.into(),
            backend_id: "llama.cpp-61dbf492-rpc-poc".into(),
            node_count: 2,
            partition_layout: "rpc-2-node-layer-split".into(),
            trusted_isolated_network_only: true,
            experimental_rpc_security_boundary_noted: true,
            claimed_rdma: false,
            negotiated_transport: NegotiatedTransport::Tcp,
            planned_requests: 12,
            accepted_parity_ok: 10,
            accepted_parity_mismatch: 0,
            failed_requests: 1,
            rejected_requests: 1,
            unfinished_requests: 0,
            network_bytes_observed: EvidenceValue::Unknown {
                reason: "no live NIC counter attached in contract harness".into(),
            },
            per_rank_memory_bytes: EvidenceValue::Unknown {
                reason: "no live device memory counter".into(),
            },
            first_token_latency_ms: EvidenceValue::Unsupported {
                reason: "contract harness reports synthetic ticks only".into(),
            },
            prefill_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host".into(),
            },
            decode_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host".into(),
            },
            small_msg_rdma_lat_ns: EvidenceValue::Unsupported {
                reason: "TCP arm does not use RDMA".into(),
            },
            concurrency: 2,
            synthetic_queueing_ticks: 12,
            synthetic_service_ticks: 44,
            exclusive_lifecycle: make_arm_partition("ggml-rpc-tcp", 8, 44, 4, 3)?,
            evidence_class: EvidenceClass::BoundedContractHarness,
        },
        ServingTopologyArm {
            arm_id: "ggml-rpc-rdma-requested-fallback-tcp".into(),
            cohort_group: "same-model-qwen3.8-27b".into(),
            model_id: model.into(),
            tokenizer_id: tok.into(),
            quantization: quant.into(),
            backend_id: "llama.cpp-61dbf492-rpc-poc".into(),
            node_count: 2,
            partition_layout: "rpc-2-node-layer-split".into(),
            trusted_isolated_network_only: true,
            experimental_rpc_security_boundary_noted: true,
            claimed_rdma: false,
            negotiated_transport: NegotiatedTransport::TcpFallbackFromRdma {
                requested: "rdma_roce".into(),
                fallback_reason: "no verified RoCE transport proof observed; explicit TCP fallback recorded".into(),
            },
            planned_requests: 12,
            accepted_parity_ok: 10,
            accepted_parity_mismatch: 0,
            failed_requests: 2,
            rejected_requests: 0,
            unfinished_requests: 0,
            network_bytes_observed: EvidenceValue::Unknown {
                reason: "no live NIC counter attached".into(),
            },
            per_rank_memory_bytes: EvidenceValue::Unknown {
                reason: "no live device memory counter".into(),
            },
            first_token_latency_ms: EvidenceValue::Unsupported {
                reason: "contract harness reports synthetic ticks only".into(),
            },
            prefill_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host".into(),
            },
            decode_tok_per_sec: EvidenceValue::Unsupported {
                reason: "physical tok/s requires live serving host".into(),
            },
            small_msg_rdma_lat_ns: EvidenceValue::Unknown {
                reason: "RDMA link absent; fell back to TCP".into(),
            },
            concurrency: 2,
            synthetic_queueing_ticks: 12,
            synthetic_service_ticks: 44,
            exclusive_lifecycle: make_arm_partition("ggml-rpc-rdma-fallback", 9, 44, 4, 3)?,
            evidence_class: EvidenceClass::BoundedContractHarness,
        },
        ServingTopologyArm {
            arm_id: "tensor-parallel-2-nccl-contract".into(),
            cohort_group: "same-model-qwen3.8-27b".into(),
            model_id: model.into(),
            tokenizer_id: tok.into(),
            quantization: quant.into(),
            backend_id: "vllm-nccl-tp2-contract".into(),
            node_count: 2,
            partition_layout: "tp2-shard-across-2-ranks".into(),
            trusted_isolated_network_only: true,
            experimental_rpc_security_boundary_noted: true,
            claimed_rdma: false,
            negotiated_transport: NegotiatedTransport::Unsupported {
                reason: "live Spark NCCL/RoCE fabric unavailable in device-free workspace (see spark-nixos#7)".into(),
            },
            planned_requests: 12,
            accepted_parity_ok: 0,
            accepted_parity_mismatch: 0,
            failed_requests: 0,
            rejected_requests: 0,
            unfinished_requests: 12,
            network_bytes_observed: EvidenceValue::Unknown {
                reason: "live NCCL fabric unavailable".into(),
            },
            per_rank_memory_bytes: EvidenceValue::Unknown {
                reason: "live Spark host unavailable".into(),
            },
            first_token_latency_ms: EvidenceValue::Unsupported {
                reason: "live Spark host unavailable".into(),
            },
            prefill_tok_per_sec: EvidenceValue::Unsupported {
                reason: "live Spark host unavailable".into(),
            },
            decode_tok_per_sec: EvidenceValue::Unsupported {
                reason: "live Spark host unavailable".into(),
            },
            small_msg_rdma_lat_ns: EvidenceValue::Unknown {
                reason: "ib_write_lat / NCCL all-reduce not executed locally".into(),
            },
            concurrency: 2,
            synthetic_queueing_ticks: 0,
            synthetic_service_ticks: 0,
            exclusive_lifecycle: make_arm_partition("tp2-nccl-unavailable", 2, 0, 0, 1)?,
            evidence_class: EvidenceClass::UnavailableExternalRuntime,
        },
    ];

    for arm in &matched_27b_arms {
        arm.validate()?;
    }

    // Negative test 1: claiming RDMA without proof MUST be rejected
    let mut bad_rdma = matched_27b_arms[3].clone();
    bad_rdma.claimed_rdma = true;
    let unverified_rdma_claim_rejected = bad_rdma.validate().is_err();

    // Negative test 2: untrusted network MUST be rejected
    let mut bad_net = matched_27b_arms[2].clone();
    bad_net.trusted_isolated_network_only = false;
    let untrusted_network_rejected = bad_net.validate().is_err();

    // Qwen3.8-2.4T-A95B byte-unit capacity feasibility (strictly separate from 27B comparison)
    const GIB: u64 = 1024 * 1024 * 1024;
    let spark_node = |id: &str| NodeMemoryBudgetPlan {
        node_id: id.into(),
        vendor_backend: "nvidia-dgx-spark-cuda-blackwell".into(),
        nominal_memory_bytes: 128 * GIB,
        os_and_runtime_headroom_bytes: 16 * GIB,
        kv_cache_and_workspace_bytes: 16 * GIB,
        usable_for_weights_bytes: 96 * GIB,
    };
    let strix_node = |id: &str| NodeMemoryBudgetPlan {
        node_id: id.into(),
        vendor_backend: "amd-strix-halo-rocm-or-vulkan".into(),
        nominal_memory_bytes: 128 * GIB,
        os_and_runtime_headroom_bytes: 16 * GIB,
        kv_cache_and_workspace_bytes: 16 * GIB,
        usable_for_weights_bytes: 96 * GIB,
    };

    let three_sparks = vec![
        spark_node("spark-1"),
        spark_node("spark-2"),
        spark_node("spark-3"),
    ];
    let three_sparks_nom: u64 = three_sparks.iter().map(|n| n.nominal_memory_bytes).sum();
    let three_sparks_use: u64 = three_sparks
        .iter()
        .map(|n| n.usable_for_weights_bytes)
        .sum();

    let mixed_five = vec![
        spark_node("spark-1"),
        spark_node("spark-2"),
        spark_node("spark-3"),
        strix_node("strix-1"),
        strix_node("strix-2"),
    ];
    let mixed_five_nom: u64 = mixed_five.iter().map(|n| n.nominal_memory_bytes).sum();
    let mixed_five_use: u64 = mixed_five.iter().map(|n| n.usable_for_weights_bytes).sum();

    let qwen_24t_feasibility = vec![
        LargeModelCapacityFeasibility {
            case_id: "qwen3.8-2.4t-3x-spark-only".into(),
            model_id: "Qwen3.8-2.4T-A95B".into(),
            active_params_note: "95B active parameters do NOT reduce the stored MoE expert weight set (full ~397 GiB smallest iq1-narrow artifact, >=450 GiB runtime RAM planning input).".into(),
            quant_artifact_pin: "unsloth-iq1-narrow-pinned-planning-input".into(),
            runtime_branch_pin: "llama.cpp-iq1-narrow-branch-unverified".into(),
            stored_artifact_bytes: 397 * GIB,
            required_runtime_ram_bytes: 450 * GIB,
            nodes: three_sparks,
            nominal_sum_bytes: three_sparks_nom,
            usable_weight_sum_bytes: three_sparks_use,
            unified_coherent_pool_established: false,
            cross_vendor_support_established: false,
            separate_from_same_model_27b_comparison: true,
            stage_status: FeasibilityStageStatus::CalculatedFeasibilityNoGo,
            blocker_reason: "3 nominal 128 GiB Sparks sum to 384 GiB nominal (288 GiB usable for weights after OS/KV headroom), below 397 GiB stored weights and 450 GiB runtime RAM; no-go without downloading weights.".into(),
        },
        LargeModelCapacityFeasibility {
            case_id: "qwen3.8-2.4t-3x-spark-plus-2x-strix".into(),
            model_id: "Qwen3.8-2.4T-A95B".into(),
            active_params_note: "Arithmetic sum across 5 heterogeneous hosts (640 GiB nominal / 480 GiB usable) and an RDMA NIC do NOT establish a coherent unified memory pool or cross-vendor iq1-narrow backend support.".into(),
            quant_artifact_pin: "unsloth-iq1-narrow-pinned-planning-input".into(),
            runtime_branch_pin: "llama.cpp-iq1-narrow-branch-unverified".into(),
            stored_artifact_bytes: 397 * GIB,
            required_runtime_ram_bytes: 450 * GIB,
            nodes: mixed_five,
            nominal_sum_bytes: mixed_five_nom,
            usable_weight_sum_bytes: mixed_five_use,
            unified_coherent_pool_established: false,
            cross_vendor_support_established: false,
            separate_from_same_model_27b_comparison: true,
            stage_status: FeasibilityStageStatus::CalculatedFeasibilityNoGo,
            blocker_reason: "Cross-vendor CUDA+ROCm/Vulkan iq1-narrow tensor format/op verification and Fabric #4/#5 physical link receipts are unverified; no-go blocker receipt completes optional stage without 397 GiB download.".into(),
        },
    ];

    // NVIDIA Spark engine cohort preflight checks (TP2 Edge-LLM vs TP3 Hyperflare)
    let spark_engine_preflights = vec![
        preflight_spark_engine_cohort(
            "tensorrt-edge-llm-tp2",
            2,
            &["tp2", "speculative_decoding", "context_reuse"],
            false,
            false,
        ),
        preflight_spark_engine_cohort(
            "hyperflare-inference-tp3",
            3,
            &["tp3", "nccl_roce"],
            false,
            false,
        ),
        preflight_spark_engine_cohort(
            "tensorrt-edge-llm-tp2-basic-qualified-control",
            2,
            &["tp2"],
            true,
            true,
        ),
    ];

    // Two-Spark arm isolating topology from attention 4-bit quantization (#8 comment)
    let ctx_tiers = vec![
        "short-2k".to_string(),
        "128k".to_string(),
        "longest_supported_within_pinned_memory".to_string(),
    ];
    let make_two_spark_row = |row_id: &str,
                              changed_factor: &str,
                              attn_quant: &str,
                              nodes: usize,
                              topo: &str,
                              transport: NegotiatedTransport| {
        TwoSparkIsolationRow {
            row_id: row_id.into(),
            changed_factor: changed_factor.into(),
            model_and_weights: "pinned-shared-two-spark-model-v1".into(),
            attention_quantization: attn_quant.into(),
            node_count: nodes,
            topology: topo.into(),
            context_tiers_declared: ctx_tiers.clone(),
            one_m_context_claimed: false,
            negotiated_transport: transport,
            small_msg_check: EvidenceValue::Unknown {
                reason: "ib_write_lat / decode-sized NCCL all-reduce requires live Spark pair (spark-nixos#7)".into(),
            },
            prefill_tok_per_sec: EvidenceValue::Unsupported {
                reason: "live Spark pair unavailable; zero invented tok/s".into(),
            },
            decode_tok_per_sec: EvidenceValue::Unsupported {
                reason: "live Spark pair unavailable; zero invented tok/s".into(),
            },
            first_token_latency_ms: EvidenceValue::Unsupported {
                reason: "live Spark pair unavailable".into(),
            },
            accepted_output_parity: "unexecuted_external_runtime_required".into(),
            evidence_class: EvidenceClass::UnavailableExternalRuntime,
        }
    };
    let two_spark_isolation_matrix = vec![
        make_two_spark_row(
            "single-spark-baseline",
            "baseline_1x_spark_full_attn",
            "bf16-attention-baseline",
            1,
            "single-spark",
            NegotiatedTransport::LocalSingleHost,
        ),
        make_two_spark_row(
            "two-spark-independent-replicas",
            "topology_2x_independent_replicas",
            "bf16-attention-baseline",
            2,
            "two-independent-replicas",
            NegotiatedTransport::LocalSingleHost,
        ),
        make_two_spark_row(
            "two-spark-layer-split-pipeline",
            "topology_layer_split_pipeline_2x",
            "bf16-attention-baseline",
            2,
            "layer-split-pipeline-2",
            NegotiatedTransport::Unsupported {
                reason: "requires live vLLM/SGLang over NCCL on two Sparks".into(),
            },
        ),
        make_two_spark_row(
            "two-spark-tp2-nccl",
            "topology_tensor_parallel_2",
            "bf16-attention-baseline",
            2,
            "tensor-parallel-2-nccl",
            NegotiatedTransport::Unsupported {
                reason: "requires live vLLM/SGLang over NCCL on two Sparks with observed RoCE vs TCP proof".into(),
            },
        ),
        make_two_spark_row(
            "single-spark-attn-4bit-quant-only",
            "quantization_only_4bit_attention_isolated",
            "4bit-attention-only",
            1,
            "single-spark",
            NegotiatedTransport::LocalSingleHost,
        ),
    ];

    for row in &two_spark_isolation_matrix {
        row.validate()?;
    }

    Ok(DistributedServingSuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_live_runtime: EvidenceClass::UnavailableExternalRuntime,
        matched_27b_arms,
        unverified_rdma_claim_rejected,
        untrusted_network_rejected,
        qwen_24t_feasibility,
        spark_engine_preflights,
        two_spark_isolation_matrix,
        non_goals_note: "Non-goals explicitly enforced: not reproducing RLX numbers, no custom RDMA transport, no 1M-context claim without pinned memory support, and no 2.4T model download.".into(),
        authority_disclaimer: "Measurement join only; Kiln retains admission, Lattice retains bindings, Aspen/Molten retain allocations, and spark-nixos#7 retains NCCL fabric qualification.".into(),
    })
}

impl DistributedServingSuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "schema",
                JsonValue::str("systems-lab.issue8.distributed-serving.v1"),
            ),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            (
                "external_live_runtime",
                JsonValue::str(self.external_live_runtime.as_str()),
            ),
            (
                "unverified_rdma_claim_rejected",
                JsonValue::Bool(self.unverified_rdma_claim_rejected),
            ),
            (
                "untrusted_network_rejected",
                JsonValue::Bool(self.untrusted_network_rejected),
            ),
            (
                "matched_27b_arms",
                JsonValue::Array(
                    self.matched_27b_arms
                        .iter()
                        .map(ServingTopologyArm::to_json)
                        .collect(),
                ),
            ),
            (
                "qwen_24t_feasibility",
                JsonValue::Array(
                    self.qwen_24t_feasibility
                        .iter()
                        .map(LargeModelCapacityFeasibility::to_json)
                        .collect(),
                ),
            ),
            (
                "spark_engine_preflights",
                JsonValue::Array(
                    self.spark_engine_preflights
                        .iter()
                        .map(SparkEnginePreflightCheck::to_json)
                        .collect(),
                ),
            ),
            (
                "two_spark_isolation_matrix",
                JsonValue::Array(
                    self.two_spark_isolation_matrix
                        .iter()
                        .map(TwoSparkIsolationRow::to_json)
                        .collect(),
                ),
            ),
            ("non_goals_note", JsonValue::str(&self.non_goals_note)),
            (
                "authority_disclaimer",
                JsonValue::str(&self.authority_disclaimer),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "# Issue #8: Replicated vs ggml RPC & Tensor-Parallel Serving Comparison\n\n\
             - **Local execution class**: `bounded_contract_harness`\n\
             - **Live Spark/RDMA/NCCL runtimes**: `unavailable_external_runtime` (zero invented `tok/s`)\n\
             - **RDMA proof gate**: unverified RDMA label rejected = `true`; untrusted network rejected = `true`\n\n\
             ## Matched Same-Model Cohort (`Qwen3.8-27B` pinned profile)\n\n\
             | Arm | Nodes | Transport | Accepted/Planned | Failed | Rejected | Unfinished | Synthetic ticks | Class |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for arm in &self.matched_27b_arms {
            writeln!(
                out,
                "| `{}` | {} | `{}` | {}/{} | {} | {} | {} | {} | `{}` |",
                arm.arm_id,
                arm.node_count,
                arm.negotiated_transport.label(),
                arm.accepted_parity_ok,
                arm.planned_requests,
                arm.failed_requests,
                arm.rejected_requests,
                arm.unfinished_requests,
                arm.synthetic_service_ticks,
                arm.evidence_class.as_str()
            )
            .expect("String write");
        }
        out.push_str(
            "\n## Optional Separate `Qwen3.8-2.4T-A95B` Capacity Feasibility Stage\n\n\
             | Case | Stored bytes | Required RAM bytes | Nominal sum bytes | Usable weight sum bytes | Stage |\n\
             | --- | --- | --- | --- | --- | --- |\n",
        );
        for f in &self.qwen_24t_feasibility {
            writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | `{}` |",
                f.case_id,
                f.stored_artifact_bytes,
                f.required_runtime_ram_bytes,
                f.nominal_sum_bytes,
                f.usable_weight_sum_bytes,
                f.stage_status.as_str()
            )
            .expect("String write");
        }
        out.push_str(
            "\n## NVIDIA Spark Engine Preflight (`TP2 Edge-LLM` vs `TP3 Hyperflare`)\n\n\
             | Cohort | Nodes | NixOS qualified | Shared model | Supported | Notes |\n\
             | --- | --- | --- | --- | --- | --- |\n",
        );
        for pf in &self.spark_engine_preflights {
            writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} |",
                pf.engine_cohort_id,
                pf.node_count,
                pf.nixos_qualified,
                pf.shared_model_available,
                pf.supported,
                pf.rejection_reason.as_deref().unwrap_or("preflight passed")
            )
            .expect("String write");
        }
        out.push_str(
            "\n## Two-Spark Topology vs Attention 4-Bit Quantization Isolation Matrix\n\n\
             | Row | Changed factor | Nodes | Attention quant | Topology | 1M claimed | Class |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        for row in &self.two_spark_isolation_matrix {
            writeln!(
                out,
                "| `{}` | `{}` | {} | `{}` | `{}` | {} | `{}` |",
                row.row_id,
                row.changed_factor,
                row.node_count,
                row.attention_quantization,
                row.topology,
                row.one_m_context_claimed,
                row.evidence_class.as_str()
            )
            .expect("String write");
        }
        out
    }
}
