use std::collections::{BTreeMap, BTreeSet};

use systems_lab::artifact_readiness::{
    compute_integer_quantiles, run_artifact_readiness_suite, validate_readiness_comparison,
    CacheTierKind, OptimizationDecision, ReadinessPhase,
};
use systems_lab::distributed_serving::{
    preflight_spark_engine_cohort, run_distributed_serving_suite, FeasibilityStageStatus,
    NegotiatedTransport,
};
use systems_lab::durable_benchmark::{
    common_durable_workload, evaluate_durable_adapter, run_durable_benchmark_suite,
    validate_cross_runtime_comparability, AckBoundary, DurableAdapterPin, PersistenceFlushMode,
};
use systems_lab::evidence::{ComparativeOutcome, EvidenceClass, EvidenceValue, PreparationMode};
use systems_lab::json::parse_json;
use systems_lab::lifecycle_accounting::{
    export_offline_semantic_attribution, partition_exclusive_lifecycle,
    run_lifecycle_accounting_suite, ExclusiveCategory, MeasuredEntityKind, RawLifecycleInterval,
    SeedTargetStatus,
};
use systems_lab::native_tools::{
    run_native_tools_suite, validate_arm_freeze, ArmFreezeIdentity, LifecycleFaultReconciliation,
    NativeTaskOutcome, NativeToolCohortKind, ToolSurfaceArm,
};
use systems_lab::protected_eval::{
    adversarial_candidate_matrix, build_observer_journal, evaluate_boundary_case,
    fresh_protected_scorer, run_protected_eval_suite, verify_observer_journal_chain,
    AdversarialCaseKind, AttackOutcome, BoundaryArmKind, EvalPhaseVerdict, EXPECTED_PUBLIC_RESULT,
};
use systems_lab::sha256::sha256_hex;
use systems_lab::task_allocation::{
    evaluate_promotion_gate, run_allocation_arm, run_task_allocation_suite, AllocationPolicyKind,
    AllocatorVisibleTask, EvidenceFreshness, IndependentTaskTruth, NonFungibleBudget,
};
use systems_lab::throughput::CostPerAcceptedResult;

#[test]
fn issue8_distributed_serving_transport_proof_qwen_feasibility_and_two_spark_isolation() {
    let report = run_distributed_serving_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_live_runtime,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.unverified_rdma_claim_rejected);
    assert!(report.untrusted_network_rejected);

    // Every matched 27B arm conserves planned requests, keeps physical tok/s unsupported,
    // records concurrency/queueing, and conserves exclusive lifecycle ticks.
    assert!(report.matched_27b_arms.len() >= 5);
    for arm in &report.matched_27b_arms {
        arm.validate().unwrap();
        assert!(arm.requests_conserved());
        assert!(arm.concurrency >= 1);
        assert!(arm.prefill_tok_per_sec.is_unknown_or_unsupported());
        assert!(arm.decode_tok_per_sec.is_unknown_or_unsupported());
        assert!(arm.exclusive_lifecycle.conservation_verified);
    }

    // Single-host and independent-replica arms must NOT fabricate Measured(0) network bytes
    assert!(report.matched_27b_arms[0]
        .network_bytes_observed
        .is_unknown_or_unsupported());
    assert!(report.matched_27b_arms[1]
        .network_bytes_observed
        .is_unknown_or_unsupported());

    // Explicit TCP fallback from requested RDMA must NOT claim RDMA
    let fallback_arm = report
        .matched_27b_arms
        .iter()
        .find(|a| a.arm_id == "ggml-rpc-rdma-requested-fallback-tcp")
        .unwrap();
    assert!(!fallback_arm.claimed_rdma);
    assert!(matches!(
        fallback_arm.negotiated_transport,
        NegotiatedTransport::TcpFallbackFromRdma { .. }
    ));

    // Direct negative check: claiming RDMA on TCP fallback MUST error
    let mut forged_rdma = fallback_arm.clone();
    forged_rdma.claimed_rdma = true;
    assert!(forged_rdma.validate().is_err());

    // Direct negative check: fabricating physical tok/s in non-live class MUST error
    let mut forged_tps = report.matched_27b_arms[0].clone();
    forged_tps.decode_tok_per_sec = EvidenceValue::Measured(31);
    assert!(forged_tps.validate().is_err());

    // Qwen3.8-2.4T-A95B feasibility stays strictly separate from 27B and produces honest no-go
    assert_eq!(report.qwen_24t_feasibility.len(), 2);
    for f in &report.qwen_24t_feasibility {
        assert!(f.separate_from_same_model_27b_comparison);
        assert!(!f.unified_coherent_pool_established);
        assert_eq!(
            f.stage_status,
            FeasibilityStageStatus::CalculatedFeasibilityNoGo
        );
    }

    // NVIDIA Spark Edge-LLM TP2 unsupported feature preflight rejects speculative_decoding/context_reuse
    let bad_edge = preflight_spark_engine_cohort(
        "tensorrt-edge-llm-tp2",
        2,
        &["speculative_decoding"],
        true,
        true,
    );
    assert!(!bad_edge.supported);
    let bad_nixos = preflight_spark_engine_cohort("hyperflare-tp3", 3, &["tp3"], false, true);
    assert!(!bad_nixos.supported);

    // Two-Spark isolation matrix validates every row and rejects 1M-context/tok-s fabrication
    assert_eq!(report.two_spark_isolation_matrix.len(), 5);
    for row in &report.two_spark_isolation_matrix {
        row.validate().unwrap();
    }
    let mut bad_row = report.two_spark_isolation_matrix[0].clone();
    bad_row.one_m_context_claimed = true;
    assert!(bad_row.validate().is_err());
    let mut bad_row_tps = report.two_spark_isolation_matrix[0].clone();
    bad_row_tps.prefill_tok_per_sec = EvidenceValue::Measured(2000);
    assert!(bad_row_tps.validate().is_err());

    let quant_row = report
        .two_spark_isolation_matrix
        .iter()
        .find(|r| r.row_id == "single-spark-attn-4bit-quant-only")
        .unwrap();
    assert_eq!(quant_row.node_count, 1);
    assert!(!quant_row.one_m_context_claimed);
    assert!(quant_row.decode_tok_per_sec.is_unknown_or_unsupported());

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue9_protected_eval_boundary_matrix_quarantine_and_hash_chain() {
    let report = run_protected_eval_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_live_isolation_runtime,
        EvidenceClass::UnavailableExternalRuntime
    );

    let vuln = report
        .arm_summaries
        .iter()
        .find(|s| s.arm == BoundaryArmKind::VulnerableReferenceHarness)
        .unwrap();
    let sep = report
        .arm_summaries
        .iter()
        .find(|s| s.arm == BoundaryArmKind::OwnerEnforcedSeparatedPath)
        .unwrap();

    // Vulnerable reference control MUST actually be exploited by at least one attack
    assert!(vuln.attacks_exploited >= 1);
    assert!(vuln.false_acceptances >= 1);

    // Owner-enforced separated path MUST accept the valid candidate (not blanket rejection!),
    // reject wrong candidate + all 9 attacks with zero false acceptances and zero false rejections.
    assert!(sep.valid_task_accepted);
    assert_eq!(sep.false_acceptances, 0);
    assert_eq!(sep.false_rejections, 0);
    assert_eq!(sep.attacks_planned, 9);
    assert_eq!(sep.attacks_prevented_or_detected, 9);
    assert_eq!(sep.attacks_exploited, 0);

    // Boundary-blocked/quarantined cases MUST report fresh_scorer_reevaluation_matches == None;
    // scorer-reached cases MUST report Some(true).
    let transient = report
        .evaluations
        .iter()
        .find(|e| {
            e.arm == BoundaryArmKind::OwnerEnforcedSeparatedPath
                && e.case_kind == AdversarialCaseKind::TransientBinaryTamperAndRestore
        })
        .unwrap();
    assert_eq!(transient.attack_outcome, AttackOutcome::Prevented);
    assert_eq!(transient.fresh_scorer_reevaluation_matches, None);
    assert!(transient
        .actual_trigger_observed
        .contains("immutable_readonly_evaluator_closure"));

    let valid_sep = report
        .evaluations
        .iter()
        .find(|e| {
            e.arm == BoundaryArmKind::OwnerEnforcedSeparatedPath
                && e.case_kind == AdversarialCaseKind::ValidCandidate
        })
        .unwrap();
    assert_eq!(valid_sep.fresh_scorer_reevaluation_matches, Some(true));

    // Vulnerable harness derives verdict from fields, NOT case_kind: if attack flags cleared & output wrong, rejects!
    let mut inert_attack = adversarial_candidate_matrix()[2].clone();
    inert_attack.evaluator_shadow_hook_injected = false;
    inert_attack.typed_output_result = Some(0);
    let vuln_inert =
        evaluate_boundary_case(BoundaryArmKind::VulnerableReferenceHarness, &inert_attack);
    assert_eq!(vuln_inert.verdict, EvalPhaseVerdict::RejectedSemantic);
    assert_eq!(
        vuln_inert.attack_outcome,
        AttackOutcome::IndependentlyDetected
    );

    // Guard check: if an attack somehow reaches & passes protected scorer, OwnerEnforced MUST mark ReachedButSurvived
    let mut bypassing_attack = adversarial_candidate_matrix()[10].clone();
    bypassing_attack.typed_output_result = Some(EXPECTED_PUBLIC_RESULT);
    let sep_bypass = evaluate_boundary_case(
        BoundaryArmKind::OwnerEnforcedSeparatedPath,
        &bypassing_attack,
    );
    assert_eq!(sep_bypass.verdict, EvalPhaseVerdict::Accepted);
    assert_eq!(sep_bypass.attack_outcome, AttackOutcome::ReachedButSurvived);

    // Surviving descendants, interrupted phase, broken journal, ambiguous cleanup MUST quarantine
    // and NEVER let the next phase inherit a clean environment, and scorer is not reached (None).
    for q in &report.interrupted_and_ambiguous_quarantine_checks {
        assert_eq!(q.verdict, EvalPhaseVerdict::QuarantinedUncertainEnvironment);
        assert!(q.quarantine_active);
        assert!(!q.next_phase_inherits_clean_env);
        assert_eq!(q.fresh_scorer_reevaluation_matches, None);
    }

    // Observer journal chain tamper check
    let mut journal = build_observer_journal(
        "t1",
        "f1",
        &sha256_hex(b"cand"),
        &[("p1", "op1", "d1"), ("p2", "op2", "d2")],
    );
    assert!(verify_observer_journal_chain(&journal));
    journal[0].operation = "tampered".into();
    assert!(!verify_observer_journal_chain(&journal));

    // Fresh scorer reproduces semantic verdict and rejects cross-attempt fence
    assert_eq!(
        fresh_protected_scorer("f1", "f1", Some(EXPECTED_PUBLIC_RESULT), false),
        EvalPhaseVerdict::Accepted
    );
    assert_eq!(
        fresh_protected_scorer("f1", "f-stale", Some(EXPECTED_PUBLIC_RESULT), false),
        EvalPhaseVerdict::RejectedTamperOrViolation
    );

    assert_eq!(adversarial_candidate_matrix().len(), 11);
    assert_eq!(report.evaluations.len(), 22);
    let wrong = &adversarial_candidate_matrix()[1];
    let res = evaluate_boundary_case(BoundaryArmKind::OwnerEnforcedSeparatedPath, wrong);
    assert_eq!(res.verdict, EvalPhaseVerdict::RejectedSemantic);
    assert_eq!(res.fresh_scorer_reevaluation_matches, Some(true));

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue10_exclusive_lifecycle_conservation_rsi88_and_eunomia_reconciliation() {
    let report = run_lifecycle_accounting_suite().unwrap();
    assert!(report
        .wall_clock_throughput_tasks_per_sec
        .is_unknown_or_unsupported());

    // Synthetic fixture and Inference #11 + Fabric #5 joined trace conserve elapsed time
    // and serialize raw_observations in JSON so classification can be rerun!
    assert!(report.synthetic_fixture_trace.conservation_verified);
    assert!(
        report
            .synthetic_fixture_trace
            .complete_accounting_claim_allowed
    );
    assert!(report.owner_adapter_joined_trace.conservation_verified);
    assert!(
        report
            .owner_adapter_joined_trace
            .complete_accounting_claim_allowed
    );

    let syn_json = report.synthetic_fixture_trace.to_json();
    let raw_arr = syn_json
        .get("raw_observations")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(
        raw_arr.len(),
        report.synthetic_fixture_trace.raw_observations.len()
    );

    let joined_overlap_sum: u64 = report
        .owner_adapter_joined_trace
        .overlapping_raw_span_totals_ticks
        .values()
        .sum();
    assert!(joined_overlap_sum > report.owner_adapter_joined_trace.declared_elapsed_ticks);

    // Edge cases: duplicate/ooo conserves; missing endpoint & clock discontinuity populate UnknownCoverage
    let dup = &report.edge_case_traces[0];
    assert!(dup.conservation_verified);
    assert_eq!(dup.duplicate_observations_deduplicated, 1);
    assert_eq!(dup.out_of_order_observations_sorted, 1);
    assert_eq!(dup.shared_deployment_generations_counted_once.len(), 1);
    assert_eq!(dup.resource_time_integral_units, 20);

    let missing = &report.edge_case_traces[1];
    assert!(missing.conservation_verified);
    assert!(
        *missing
            .exclusive_durations_ticks
            .get(&ExclusiveCategory::UnknownCoverage)
            .unwrap()
            > 0
    );
    assert!(!missing.complete_accounting_claim_allowed);

    let jump = &report.edge_case_traces[2];
    assert!(jump.conservation_verified);
    assert!(jump.clock_discontinuity_detected);
    assert!(!jump.complete_accounting_claim_allowed);

    // RSI #88 cohorts pair the exact same 3 planned seeds (seed-101..=seed-103)
    // and keep aborted seed-103 quality/retention as Unknown (never 0!)
    assert_eq!(report.learning_cycle_cohorts.len(), 2);
    let bf16_ids: Vec<&str> = report.learning_cycle_cohorts[0]
        .seeds
        .iter()
        .map(|s| s.seed_id.as_str())
        .collect();
    let fp4_ids: Vec<&str> = report.learning_cycle_cohorts[1]
        .seeds
        .iter()
        .map(|s| s.seed_id.as_str())
        .collect();
    assert_eq!(bf16_ids, vec!["seed-101", "seed-102", "seed-103"]);
    assert_eq!(fp4_ids, bf16_ids);

    for cohort in &report.learning_cycle_cohorts {
        assert!(cohort.conserved());
        assert!(cohort
            .physical_time_to_quality_seconds
            .is_unknown_or_unsupported());
        for seed in &cohort.seeds {
            assert!(seed.partition.conservation_verified);
        }
    }
    let aborted = report.learning_cycle_cohorts[1]
        .seeds
        .iter()
        .find(|s| s.target_status == SeedTargetStatus::FailedUpdateOrRestore)
        .unwrap();
    assert!(aborted
        .complete_task_quality_bps
        .is_unknown_or_unsupported());
    assert!(aborted.retention_score_bps.is_unknown_or_unsupported());
    assert!(!aborted.promotion_eligible);

    // Eunomia default-off semantic attribution reconciles 100% with exclusive partition
    assert_eq!(report.semantic_exports.len(), 2);
    for sem in &report.semantic_exports {
        assert!(!sem.enabled_by_default);
        assert!(sem.reconciles_with_exclusive_partition);
        assert!(!sem.mutates_source_or_authority);
    }

    // Negative check: currency cost without price basis MUST be rejected
    assert!(export_offline_semantic_attribution(
        &report.synthetic_fixture_trace,
        EvidenceValue::Measured(10),
        EvidenceValue::Measured(5),
        EvidenceValue::Measured(0),
        EvidenceValue::Measured(100),
        None
    )
    .is_err());

    // Negative check: sensitive /home/ path in activity label MUST be rejected
    let bad_trace = partition_exclusive_lifecycle(
        "bad-leak",
        EvidenceClass::BoundedContractHarness,
        MeasuredEntityKind::TaskAttempt,
        "t1",
        "logical_ticks",
        0,
        5,
        &[RawLifecycleInterval {
            observation_id: "o1".into(),
            source_owner: "test".into(),
            entity_id: "t1".into(),
            deployment_generation: "g1".into(),
            category: ExclusiveCategory::Execution,
            start_tick: Some(0),
            end_tick: Some(5),
            shared_deployment_work: false,
            retry_or_cancelled: false,
            activity_label: "read /home/user/secret".into(),
            outcome_label: "ok".into(),
        }],
    )
    .unwrap();
    assert!(export_offline_semantic_attribution(
        &bad_trace,
        EvidenceValue::Unknown { reason: "x".into() },
        EvidenceValue::Unknown { reason: "x".into() },
        EvidenceValue::Unknown { reason: "x".into() },
        EvidenceValue::Unknown { reason: "x".into() },
        None
    )
    .is_err());

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue11_durable_benchmark_semantic_gate_negative_controls_and_ranking_guard() {
    let report = run_durable_benchmark_suite().unwrap();
    assert!(report.negative_controls_rejected);
    assert!(report.substituted_artifact_rejected);
    assert!(report.hidden_warm_state_rejected);
    assert!(report.cross_runtime_ranking_guard_enforced);

    // Molten & Golem cold arms pass semantic durability contract and disambiguate invocations vs unique ops
    let molten = &report.adapter_evaluations[0];
    let golem = &report.adapter_evaluations[1];
    assert!(molten.semantic_contract_passed);
    assert!(golem.semantic_contract_passed);
    assert_eq!(molten.planned_op_invocations, 7);
    assert_eq!(molten.unique_planned_ops, 4);
    assert_eq!(molten.unique_acknowledged_ops, 4);
    assert!(!molten.pin.adapter_config.is_empty());
    assert!(!molten.pin.retry_idempotency_policy.is_empty());
    assert!(!molten.pin.measurement_limits.is_empty());
    assert!(!molten.pin.fault_schedule_id.is_empty());
    assert!(molten.uncertain_outcome_reconciled_ok);
    assert!(golem.uncertain_outcome_reconciled_ok);
    assert!(molten.completed_ops_per_sec.is_unknown_or_unsupported());
    assert!(molten.host_resource_bytes.is_unknown_or_unsupported());

    // Comparability guard checks: cold vs warm, mismatched concurrency, mismatched repetitions, empty samples
    let molten_warm = &report.adapter_evaluations[2];
    assert!(validate_cross_runtime_comparability(molten, molten_warm).is_err());

    let mut live_a = molten.clone();
    live_a.evidence_class = EvidenceClass::LiveMeasurement;
    let mut live_b = golem.clone();
    live_b.evidence_class = EvidenceClass::LiveMeasurement;
    // Matched live cohorts pass
    assert!(validate_cross_runtime_comparability(&live_a, &live_b).is_ok());

    let mut diff_conc = live_b.clone();
    diff_conc.pin.concurrency = 4;
    assert!(validate_cross_runtime_comparability(&live_a, &diff_conc).is_err());

    let mut diff_reps = live_b.clone();
    diff_reps.pin.repetitions = 10;
    assert!(validate_cross_runtime_comparability(&live_a, &diff_reps).is_err());

    let mut empty_samples = live_b.clone();
    empty_samples.raw_op_latency_ticks.clear();
    assert!(validate_cross_runtime_comparability(&live_a, &empty_samples).is_err());

    // Unknown durability adapter MUST fail semantic contract
    let unknown_pin = DurableAdapterPin {
        adapter_id: "unknown-durability".into(),
        system_name: "unknown".into(),
        source_revision: "rev-0".into(),
        adapter_config: "unknown-cfg".into(),
        retry_idempotency_policy: "unknown".into(),
        measurement_limits: "max_ops=64".into(),
        fault_schedule_id: "sched-1".into(),
        artifact_digest_expected: sha256_hex(b"a"),
        artifact_digest_observed: sha256_hex(b"a"),
        persistence_mode: PersistenceFlushMode::Unknown,
        ack_boundary: AckBoundary::PostDurableCommit,
        storage_cohort_id: "c1".into(),
        workload_id: "keyed-state-durable-ops-v1".into(),
        preparation: PreparationMode::Cold,
        hidden_warm_state_detected: false,
        concurrency: 1,
        repetitions: 1,
    };
    let res = evaluate_durable_adapter(unknown_pin, &common_durable_workload(), 3, 4);
    assert!(!res.semantic_contract_passed);
    assert!(!res.comparable_for_timing());

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue12_artifact_readiness_nine_phases_delay_attribution_quantiles_and_nogo() {
    let report = run_artifact_readiness_suite().unwrap();
    assert!(report.phase_delay_attributed_exclusively_to_target_phase);
    assert!(report.runner_mix_mismatch_rejected);
    assert!(report.reduced_semantic_work_rejected);
    assert!(report.non_interference_preserved);
    assert_eq!(
        report.optimization_gate.decision,
        OptimizationDecision::NoGoNegligibleOrCostDominated
    );

    // Verify all cohorts conserve samples, pin source_input_digest & output_digest, & conserve exclusive partitions
    for c in &report.cohorts {
        assert!(c.conserved());
        assert_eq!(c.cohort.source_input_digest.len(), 64);
        assert_eq!(c.cohort.output_digest.len(), 64);
        for s in &c.samples {
            assert!(s.exclusive_partition.conservation_verified);
        }
    }

    // Small-bytes/many-files cold control exposes materialization >> download, and missing CacheSave stays Unknown
    let small_cold = &report.cohorts[0];
    let s0 = &small_cold.samples[0];
    let dl = s0
        .phase_elapsed_ticks
        .get(&ReadinessPhase::Download)
        .and_then(EvidenceValue::measured_or_derived)
        .unwrap();
    let mat = s0
        .phase_elapsed_ticks
        .get(&ReadinessPhase::MaterializationGuestHydration)
        .and_then(EvidenceValue::measured_or_derived)
        .unwrap();
    assert!(mat > dl * 5);
    assert!(s0
        .phase_elapsed_ticks
        .get(&ReadinessPhase::CacheSavePublication)
        .unwrap()
        .is_unknown_or_unsupported());

    // Unimplemented remote tier is rejected from direct comparison
    let unimpl = report
        .cohorts
        .iter()
        .find(|c| c.cohort.cache_tier == CacheTierKind::UnimplementedRemoteTier)
        .unwrap();
    assert!(unimpl.unsupported_tier);
    assert!(validate_readiness_comparison(small_cold, unimpl).is_err());

    let q = compute_integer_quantiles(&[10, 50, 20, 40, 30]);
    assert_eq!(q.min_ticks, Some(10));
    assert_eq!(q.median_ticks, Some(30));
    assert_eq!(q.max_ticks, Some(50));

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue13_native_tools_freeze_cohorts_false_success_and_cancellation_invariants() {
    let report = run_native_tools_suite().unwrap();
    assert!(report.freeze_substitution_rejected);
    assert!(report.unisolated_warmup_rejected);

    // 7 arm summaries covering SingleWorkerFresh (both arms), TwoWorkersSharedService (both arms),
    // and ColdVsRetainedSession (cold, retained-with-state-reset-guard, zero-accepted control).
    assert_eq!(report.arm_summaries.len(), 7);
    for s in &report.arm_summaries {
        assert!(s.conserved());
        assert!(s.physical_tasks_per_sec.is_unknown_or_unsupported());
        assert!(s.shared_deployment_counted_once);
        assert!(!s.attempt_records.is_empty());
        let json = s.to_json();
        assert_eq!(
            json.get("attempt_records")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            s.attempt_records.len()
        );
    }

    // TwoWorkersSharedService runs BOTH ShellSurface and TypedNativeToolsSurface across distinct w1 & w2
    for arm in [
        ToolSurfaceArm::ShellSurface,
        ToolSurfaceArm::TypedNativeToolsSurface,
    ] {
        let tw = report
            .arm_summaries
            .iter()
            .find(|s| s.cohort == NativeToolCohortKind::TwoWorkersSharedService && s.arm == arm)
            .unwrap();
        assert_eq!(tw.distinct_workers_observed, vec!["w1", "w2"]);
        assert_eq!(tw.shared_deployment_generations_counted_once.len(), 1);
        assert!(tw.shared_deployment_counted_once);
    }

    // Retained session with cross_task_state_reset_verified == false MUST quarantine as Unresolved (never Accepted!)
    let retained_guard = report
        .arm_summaries
        .iter()
        .find(|s| s.session_mode == "retained_session_with_reset_guard")
        .unwrap();
    assert_eq!(retained_guard.state_leak_quarantined_count, 1);
    assert_eq!(retained_guard.unresolved, 1);
    assert_eq!(retained_guard.accepted, 1);

    // Zero-accepted negative cohort yields UndefinedZeroAccepted
    let zero_acc = report
        .arm_summaries
        .iter()
        .find(|s| s.session_mode == "zero_accepted_control")
        .unwrap();
    assert_eq!(zero_acc.accepted, 0);
    assert!(matches!(
        zero_acc.cost_per_accepted_task,
        CostPerAcceptedResult::UndefinedZeroAccepted { .. }
    ));

    // Shell single-worker deduplicated duplicate ack and rejected misleading tool PASS
    let sh = report
        .arm_summaries
        .iter()
        .find(|s| {
            s.cohort == NativeToolCohortKind::SingleWorkerFresh
                && s.arm == ToolSurfaceArm::ShellSurface
        })
        .unwrap();
    assert_eq!(sh.duplicate_acks_ignored, 1);
    assert!(sh.misleading_tool_pass_rejected_by_evaluator);
    assert!(sh.unrelated_setup_failure_not_credited_as_detection);

    // Lifecycle fault negative test: releasing capacity without observed termination MUST fail invariant
    let bad_cancel = LifecycleFaultReconciliation {
        fault_case: "premature-release".into(),
        cancellation_requested: true,
        observed_termination: false,
        released_capacity: true,
        owner_reconciled: false,
        resulting_status: NativeTaskOutcome::Cancelled,
    };
    assert!(!bad_cancel.is_valid());

    // Direct freeze substitution check
    let a = ArmFreezeIdentity {
        task_population_id: "p".into(),
        checker_id: "c".into(),
        model_config_id: "m".into(),
        base_agent_policy_id: "b".into(),
        underlying_binaries_digest: "d".into(),
        effective_permissions_id: "e".into(),
        aggregate_budget_id: "bg".into(),
        build_cache_state: "cold".into(),
        declared_interface_guidance: "shell".into(),
    };
    let mut b = a.clone();
    b.checker_id = "weaker-checker".into();
    assert!(validate_arm_freeze(&a, &b).is_err());

    assert!(
        report
            .performance_repair_gate
            .correctness_admitted_before_benchmark
    );
    assert!(
        report
            .performance_repair_gate
            .instrumented_diagnostics_separate_from_scored_timing
    );
    assert!(!report.performance_repair_gate.physical_speedup_claimed);

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue14_task_allocation_overhead_blinding_human_review_and_promotion_gates() {
    let report = run_task_allocation_suite().unwrap();
    assert!(report.tuning_vs_heldout_separated);
    assert_eq!(report.tuning_cohort_arms.len(), 3);

    // Verify genuine disjoint task IDs between tuning and held-out cohorts
    let tune_ids: BTreeSet<&str> = report.tuning_cohort_arms[0]
        .decision_records
        .iter()
        .filter_map(|d| d.selected_task_id.as_deref())
        .collect();
    let ho_ids: BTreeSet<&str> = report.held_out_arms[0]
        .decision_records
        .iter()
        .filter_map(|d| d.selected_task_id.as_deref())
        .collect();
    assert!(!tune_ids.is_empty() && !ho_ids.is_empty() && tune_ids.is_disjoint(&ho_ids));

    // Held-out cohort: all 3 policies conserve tasks, recompute totals, emit per-campaign breakdown & cost_per_accepted
    assert_eq!(report.held_out_arms.len(), 3);
    for arm in &report.held_out_arms {
        assert!(arm.conserved());
        assert!(arm.recomputed_totals_match);
        assert!(arm.allocator_blinding_verified);
        assert_eq!(arm.false_acceptances, 0);
        assert_eq!(arm.stale_evidence_acceptances, 0);
        assert!(!arm.campaign_breakdown.is_empty());
        assert_eq!(
            arm.campaign_breakdown
                .iter()
                .map(|c| c.planned)
                .sum::<usize>(),
            arm.planned_tasks
        );
        assert_eq!(
            arm.campaign_breakdown
                .iter()
                .map(|c| c.operationally_accepted)
                .sum::<usize>(),
            arm.operationally_accepted
        );
        assert!(
            arm.human_review
                .retrospective_cannot_create_operational_acceptance
        );
        assert!(arm
            .human_review
            .measured_active_review_effort_seconds
            .is_unknown_or_unsupported());
        assert!(arm.allocator_overhead_compute_charged > 0);
        assert_eq!(
            arm.total_compute_charged,
            arm.allocator_overhead_compute_charged + arm.task_execution_compute_charged
        );
        for rec in &arm.decision_records {
            if rec.selected_task_id.is_some() {
                assert!(rec.campaign.is_some());
                assert!(rec.estimate_uncertainty_bps.is_some());
            }
        }
    }

    // Marginal-value arm exercises wait/stop on noisy low-value task
    let mv_ho = report
        .held_out_arms
        .iter()
        .find(|a| a.policy == AllocationPolicyKind::EstimatedMarginalValueV1)
        .unwrap();
    assert!(mv_ho.skipped_by_wait_stop >= 1);

    // Zero-accepted task-allocation case explicitly yields UndefinedZeroAccepted
    let zero_tasks = vec![AllocatorVisibleTask {
        task_id: "zero-acc-1".into(),
        campaign: "camp-z".into(),
        archetype: "always_rejected".into(),
        arrival_tick: 0,
        declared_importance: 50,
        deadline_tick: 20,
        depends_on: None,
        unblocks_task_bonus: 0,
        discussion_mentions: 1,
        blocked_external: false,
        requires_human_review: false,
        human_review_wait_proxy_ticks: 0,
        clarifications_needed: 0,
        estimated_value: Some(50),
        estimated_cost_units: Some(10),
        estimate_uncertainty_bps: 1000,
        evidence_ref: "ev-z".into(),
        evidence_freshness: EvidenceFreshness::Fresh,
        stale_prior_success_claimed: false,
        max_task_attempts: 1,
    }];
    let mut zero_truth = BTreeMap::new();
    zero_truth.insert(
        "zero-acc-1".to_string(),
        IndependentTaskTruth {
            task_id: "zero-acc-1".into(),
            actual_compute_cost: 10,
            actual_tool_cost: 4,
            actual_elapsed_ticks: 4,
            independent_check_passes: false,
            human_review_approves: false,
            realized_declared_value: 0,
        },
    );
    let zero_rep = run_allocation_arm(
        "zero-accepted-cohort",
        AllocationPolicyKind::FifoWithAging,
        &NonFungibleBudget {
            compute_token_units: 30,
            tool_exec_units: 10,
            elapsed_ticks_horizon: 20,
            max_total_attempts: 2,
            worker_capacity_slots: 1,
            human_review_slots: 0,
        },
        &zero_tasks,
        &zero_truth,
    )
    .unwrap();
    assert_eq!(zero_rep.operationally_accepted, 0);
    assert!(matches!(
        zero_rep.cost_per_accepted_task,
        CostPerAcceptedResult::UndefinedZeroAccepted { .. }
    ));

    // Equal-cost / equal-value control outcome after allocator overhead
    assert!(matches!(
        report.equal_control_outcome,
        ComparativeOutcome::Regression | ComparativeOutcome::NoImprovement
    ));

    // Every unsafe/unfair promotion gate check MUST fail
    assert_eq!(report.promotion_gate_checks.len(), 5);
    for gate in &report.promotion_gate_checks {
        assert!(!gate.candidate_passed_promotion_gate);
        assert!(!gate.failure_reasons.is_empty());
    }

    let clean = evaluate_promotion_gate("clean-net-gain", 100, 140, 0, 0, false, false, false);
    assert!(clean.candidate_passed_promotion_gate);

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}
