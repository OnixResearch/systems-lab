use std::collections::{BTreeMap, BTreeSet};

use systems_lab::composition::{
    compute_shared_deployment_accounting, run_cohort_drift_preflight, run_composition_pilot,
    CompositionBinding, DriftStatus, HarnessCapabilities, ObservedRepoCheckout, RepoPinDeclaration,
};
use systems_lab::evidence::{
    memory_integrity_fixtures, reevaluate_synthetic_record, run_manifest_validation_suite,
    scan_for_forbidden_content, validate_artifact_bundle, validate_cohort_compatibility,
    validate_manifest, ErrorCounterObservation, EvidenceClass, EvidenceValue, MemoryDomain,
    MemoryEnabledMode, PreparationMode, PublicationState,
};
use systems_lab::fairness::{
    run_fairness_arm, run_fairness_suite, DispatchPolicy, FairnessArm, ParentBudgetLedger,
    WorkloadFamily,
};
use systems_lab::fixture;
use systems_lab::recovery::{
    check_checkpoint_compatibility, run_recovery_suite, ChaosControlProfile, FaultPosition,
    FaultRecoveryCase, ReconciliationState, RecoveryArmKind, RevocationCohortArm,
};
use systems_lab::serving_fixture::{
    run_serving_fixture_suite, AdapterCapabilities, CleanupStatus, ServingArm,
    ServingRequestOutcome,
};
use systems_lab::storage::{
    evaluate_storage_recommendation, run_storage_suite, validate_retention_plan,
    ObjectProtectionClass, ReceiptRowStatus, RetentionObjectEntry, StorageCohortKind,
    StorageRecommendation,
};
use systems_lab::throughput::{
    evaluate_agent_trace_job, evaluate_whole_task_arm, run_throughput_suite, AgentJobOutcome,
    AgentTraceJob, AgentTraceStep, CandidateOutputSubmission, CostPerAcceptedResult,
    FrozenTaskSpec, SubmissionTransportState, TraceEvidenceClass,
};

#[test]
fn issue1_serving_fixture_isolation_and_scenarios() {
    let bad_caps = [
        AdapterCapabilities {
            experiment_owned_resources_only: false,
            registers_production_endpoint: false,
            evicts_unrelated_models: false,
            drops_host_wide_caches: false,
            infers_allocation_authority_from_telemetry: false,
            supports_queue_delay_counter: true,
            supports_gpu_memory_counter: false,
            supports_live_physical_host: false,
        },
        AdapterCapabilities {
            experiment_owned_resources_only: true,
            registers_production_endpoint: true,
            evicts_unrelated_models: false,
            drops_host_wide_caches: false,
            infers_allocation_authority_from_telemetry: false,
            supports_queue_delay_counter: true,
            supports_gpu_memory_counter: false,
            supports_live_physical_host: false,
        },
        AdapterCapabilities {
            experiment_owned_resources_only: true,
            registers_production_endpoint: false,
            evicts_unrelated_models: true,
            drops_host_wide_caches: false,
            infers_allocation_authority_from_telemetry: false,
            supports_queue_delay_counter: true,
            supports_gpu_memory_counter: false,
            supports_live_physical_host: false,
        },
        AdapterCapabilities {
            experiment_owned_resources_only: true,
            registers_production_endpoint: false,
            evicts_unrelated_models: false,
            drops_host_wide_caches: true,
            infers_allocation_authority_from_telemetry: false,
            supports_queue_delay_counter: true,
            supports_gpu_memory_counter: false,
            supports_live_physical_host: false,
        },
        AdapterCapabilities {
            experiment_owned_resources_only: true,
            registers_production_endpoint: false,
            evicts_unrelated_models: false,
            drops_host_wide_caches: false,
            infers_allocation_authority_from_telemetry: true,
            supports_queue_delay_counter: true,
            supports_gpu_memory_counter: false,
            supports_live_physical_host: false,
        },
    ];
    for cap in bad_caps {
        assert!(cap.validate_isolation().is_err());
    }

    let report = run_serving_fixture_suite().unwrap();
    assert_eq!(
        report.physical_runtime_gate.evidence_class,
        EvidenceClass::UnavailableExternalRuntime
    );
    for trial in &report.trials {
        assert!(trial.population.conserved());
        assert!(!trial.initial_probe.establishes_current_admission_capacity);
        assert!(trial.wall_clock_tasks_per_sec.is_unknown_or_unsupported());
        assert!(trial.gpu_memory_counter.is_unknown_or_unsupported());
    }

    // Cold two-clients-one-service with queue_limit = 2 MUST NOT bypass queue_limit on delayed readiness
    let cold_cap = report
        .trials
        .iter()
        .find(|t| {
            t.scenario_name == "two-clients-one-service"
                && t.preparation == PreparationMode::Cold
                && t.arm == ServingArm::CapacityAware
        })
        .unwrap();
    assert_eq!(cold_cap.population.admitted, 2);
    assert_eq!(cold_cap.population.completed, 2);
    assert_eq!(cold_cap.population.waiting, 2);

    // Delayed readiness (queue_limit = 4): fixed rejects, capacity-aware waits and completes
    let dr_fixed = report
        .trials
        .iter()
        .find(|t| t.scenario_name == "delayed-readiness" && t.arm == ServingArm::FixedBaseline)
        .unwrap();
    let dr_cap = report
        .trials
        .iter()
        .find(|t| t.scenario_name == "delayed-readiness" && t.arm == ServingArm::CapacityAware)
        .unwrap();
    assert!(dr_fixed.population.rejected > 0);
    assert_eq!(dr_cap.population.completed, dr_cap.population.planned);

    // Stale generation triggers explicit failures
    let stale = report
        .trials
        .iter()
        .find(|t| t.scenario_name == "stale-generation")
        .unwrap();
    assert!(stale.population.failed > 0);

    // Cleanup failure retained without erasing workload results
    let cleanup_fail = report
        .trials
        .iter()
        .find(|t| t.scenario_name == "cleanup-failure")
        .unwrap();
    assert_eq!(
        cleanup_fail.cleanup_status,
        CleanupStatus::CleanupFailedRetained
    );
    assert_eq!(cleanup_fail.population.planned, 4);

    // Soft-affinity transfer-free load escape routes overflow to peer replica
    let escape = report
        .trials
        .iter()
        .find(|t| {
            t.scenario_name == "soft-affinity-load-escape-transfer-free"
                && t.arm == ServingArm::CapacityAware
        })
        .unwrap();
    assert!(escape
        .requests
        .iter()
        .any(|r| r.escaped_to_instance.as_deref() == Some("svc-escape-peer")));

    // Post-dispatch unresolved is distinct from pre-dispatch rejection
    let unresolved = report
        .trials
        .iter()
        .find(|t| t.scenario_name == "post-dispatch-unresolved-control")
        .unwrap();
    assert!(unresolved
        .requests
        .iter()
        .any(|r| r.admitted && r.outcome == ServingRequestOutcome::Unresolved));
}

#[test]
fn issue2_composition_single_residency_multiharness_and_lockstep_drift() {
    let report = run_composition_pilot().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.live_composition_status,
        EvidenceClass::UnavailableExternalRuntime
    );

    // Single-counted resident model allocation (and duplicate worker_id consistency)
    let acct = compute_shared_deployment_accounting(
        "gen-1",
        16_000,
        &[("w1".into(), 1_000), ("w2".into(), 1_000)],
    );
    assert_eq!(acct.resident_counted_times, 1);
    assert_eq!(acct.total_unique_allocated_mib, 18_000);
    let dup_worker_acct = compute_shared_deployment_accounting(
        "gen-1",
        16_000,
        &[("w1".into(), 1_000), ("w1".into(), 500)],
    );
    assert_eq!(
        dup_worker_acct.worker_execution_allocations_mib["w1"],
        1_500
    );
    assert_eq!(dup_worker_acct.total_unique_allocated_mib, 17_500);

    // No-model and hosted-API controls never fabricate GPU reservations
    assert_eq!(report.no_model_control.gpu_reservation_mib, None);
    assert_eq!(report.hosted_api_control.gpu_reservation_mib, None);
    assert!(report
        .hosted_api_control
        .physical_placement
        .is_unknown_or_unsupported());

    // Binding rejects secrets & raw handles
    let mut bad_binding: CompositionBinding = report.bindings[0].clone();
    bad_binding.backend_id = "Bearer secret-token".into();
    assert!(bad_binding.validate_no_secrets_or_handles().is_err());
    bad_binding.backend_id = "handle://raw-fd".into();
    assert!(bad_binding.validate_no_secrets_or_handles().is_err());

    // Projection vs authoritative cases have zero silent substitution
    assert!(report.projection_vs_authoritative.len() >= 4);
    assert!(report
        .projection_vs_authoritative
        .iter()
        .all(|c| !c.silent_substitution_occurred));

    // Multi-harness preflight rejects missing required cancellation & visibility-as-enforcement
    assert!(report.multi_harness.preflight_rejection_verified);
    assert!(report.multi_harness.control_mismatch_detected);
    let mut bad_harness: HarnessCapabilities = report.multi_harness.harnesses[0].clone();
    bad_harness.claims_control_enforcement_from_visibility = true;
    assert!(bad_harness.preflight(false).is_err());

    // Lockstep drift preflight covers all 4 statuses and never mutates revisions
    let statuses: BTreeSet<DriftStatus> = report.drift_preflight.iter().map(|d| d.status).collect();
    assert!(statuses.contains(&DriftStatus::Aligned));
    assert!(statuses.contains(&DriftStatus::ManifestLockfileMismatch));
    assert!(statuses.contains(&DriftStatus::ArtifactDigestMismatch));
    assert!(statuses.contains(&DriftStatus::MissingEvidence));
    assert!(report.drift_preflight.iter().all(|d| !d.revisions_mutated));

    // Empty observation list and missing toolchain/schema report MissingEvidence explicitly
    let pin = RepoPinDeclaration {
        owner_repo: "OnixResearch/missing".into(),
        declared_source_rev: "abc".into(),
        declared_lockfile_rev: "abc".into(),
        declared_toolchain: "1.85.1".into(),
        declared_schema_rev: "v1".into(),
        declared_artifact_digest: "000".into(),
    };
    let missing = run_cohort_drift_preflight(
        std::slice::from_ref(&pin),
        &[ObservedRepoCheckout {
            owner_repo: "OnixResearch/missing".into(),
            observed_source_rev: None,
            observed_lockfile_rev: None,
            observed_toolchain: None,
            observed_schema_rev: None,
            observed_artifact_digest: None,
        }],
    );
    assert_eq!(missing[0].status, DriftStatus::MissingEvidence);
    let missing_toolchain = run_cohort_drift_preflight(
        std::slice::from_ref(&pin),
        &[ObservedRepoCheckout {
            owner_repo: "OnixResearch/missing".into(),
            observed_source_rev: Some("abc".into()),
            observed_lockfile_rev: Some("abc".into()),
            observed_toolchain: None,
            observed_schema_rev: Some("v1".into()),
            observed_artifact_digest: Some("000".into()),
        }],
    );
    assert_eq!(missing_toolchain[0].status, DriftStatus::MissingEvidence);
    let missing_schema = run_cohort_drift_preflight(
        &[pin],
        &[ObservedRepoCheckout {
            owner_repo: "OnixResearch/missing".into(),
            observed_source_rev: Some("abc".into()),
            observed_lockfile_rev: Some("abc".into()),
            observed_toolchain: Some("1.85.1".into()),
            observed_schema_rev: None,
            observed_artifact_digest: Some("000".into()),
        }],
    );
    assert_eq!(missing_schema[0].status, DriftStatus::MissingEvidence);
}

#[test]
fn issue3_independent_throughput_deduplication_and_agent_trace_jobs() {
    let report = run_throughput_suite().unwrap();
    assert!(report.baseline_arm.conserved());
    assert!(report.candidate_arm.conserved());
    assert!(report.zero_accepted_control.conserved());

    // Backend self-reported successes exceed independently accepted tasks!
    assert!(
        report.baseline_arm.backend_self_reported_successes > report.baseline_arm.accepted as u32
    );
    // Duplicate ack & duplicate successful retry never create > 1 accepted task
    assert_eq!(report.baseline_arm.accepted, 1);
    assert_eq!(report.baseline_arm.duplicate_acks_ignored, 1);
    assert!(report.baseline_arm.total_failed_attempts_retained >= 6);
    assert_eq!(report.candidate_arm.accepted, 3);
    assert_eq!(report.candidate_arm.duplicate_acks_ignored, 1);

    // Unknown cost never coerced to 0; zero-accepted has explicit UndefinedZeroAccepted
    assert!(report.baseline_arm.total_unknown_cost_fields > 0);
    assert!(matches!(
        report.baseline_arm.cost_per_accepted,
        CostPerAcceptedResult::PartialUnknownCost { .. }
    ));
    assert!(matches!(
        report.zero_accepted_control.cost_per_accepted,
        CostPerAcceptedResult::UndefinedZeroAccepted { .. }
    ));

    // Physical throughput unsupported in contract harness, permitted ONLY in LiveMeasurement
    assert!(report
        .candidate_arm
        .accepted_tasks_per_measured_second
        .is_unknown_or_unsupported());
    let live_corpus = vec![FrozenTaskSpec {
        task_id: "live-0".into(),
        task_contract_id: "c".into(),
        expected_check_id: "chk".into(),
        input_digest: "in".into(),
        expected_answer: "ok".into(),
        max_attempts: 1,
        deadline_ticks: 10,
    }];
    let live_sub = vec![CandidateOutputSubmission {
        task_id: "live-0".into(),
        response_task_id: "live-0".into(),
        attempt_index: 1,
        ack_id: "a1".into(),
        backend_claimed_success: true,
        emitted_answer: Some("ok".into()),
        partial: false,
        checker_fault: false,
        transport_outcome: SubmissionTransportState::Delivered,
        waiting_ticks: 1,
        dispatch_ticks: 1,
        model_tool_ticks: 1,
        checking_ticks: 1,
        recovery_ticks: 0,
        worker_cost: EvidenceValue::Measured(1),
        service_cost: EvidenceValue::Measured(1),
        checker_cost: EvidenceValue::Measured(1),
        coordination_cost: EvidenceValue::Measured(1),
        cleanup_cost: EvidenceValue::Measured(1),
    }];
    let live = evaluate_whole_task_arm(
        "live-qualified",
        EvidenceClass::LiveMeasurement,
        &live_corpus,
        &live_sub,
        Some(1),
    )
    .unwrap();
    assert_eq!(
        live.accepted_tasks_per_measured_second,
        EvidenceValue::Derived(1)
    );

    // Multi-request job counts 1 accepted job (never 3!) and guards all negative controls
    let accepted_job = report
        .agent_trace_jobs
        .iter()
        .find(|j| j.job_id == "job-accepted-3req")
        .unwrap();
    assert_eq!(accepted_job.service_requests_executed, 3);
    assert_eq!(accepted_job.accepted_jobs_delta, 1);

    let open_loop = report
        .agent_trace_jobs
        .iter()
        .find(|j| j.job_id == "job-open-loop-replay-only")
        .unwrap();
    assert_eq!(
        open_loop.outcome,
        AgentJobOutcome::ReplayWorkloadOnlyUnchecked
    );
    assert_eq!(open_loop.accepted_jobs_delta, 0);

    // Content-dependent branch divergence cannot silently reuse scripted branch
    let diverged = evaluate_agent_trace_job(&AgentTraceJob {
        job_id: "div".into(),
        task_id: "t".into(),
        attempt_id: "a".into(),
        trace_class: TraceEvidenceClass::ClosedLoopExecution,
        required_branch_ids: vec!["s1".into()],
        steps: vec![AgentTraceStep {
            step_id: "s1".into(),
            depends_on: vec![],
            expected_branch_token: Some("tool-a".into()),
            actual_branch_token: Some("tool-b".into()),
            tool_delay_ticks: 0,
            service_ticks: 1,
            prompt_tokens: 10,
            output_tokens: 5,
            prefix_reused_tokens: 0,
            dropped: false,
            duplicate_request: false,
        }],
        independent_check_passed: Some(true),
        premature_completion_claimed: false,
    });
    assert_eq!(
        diverged.outcome,
        AgentJobOutcome::IncompatibleBranchDivergence
    );
    assert_eq!(diverged.accepted_jobs_delta, 0);
}

#[test]
fn issue4_fairness_reservation_debits_and_heterogeneous_dispatch() {
    let report = run_fairness_suite().unwrap();
    assert_eq!(report.fairness_matrix.len(), 12);
    for r in &report.fairness_matrix {
        assert_eq!(r.planned, r.completed + r.expired_or_starved);
    }

    // Service-time fairness reduces short-campaign wait vs task-count RR on heterogeneous durations
    let rr = run_fairness_arm(
        WorkloadFamily::HeterogeneousTaskDuration,
        FairnessArm::TaskCountRoundRobin,
        4,
        40,
    );
    let stf = run_fairness_arm(
        WorkloadFamily::HeterogeneousTaskDuration,
        FairnessArm::ServiceTimeFairness,
        4,
        40,
    );
    let rr_short = rr
        .campaigns
        .iter()
        .find(|c| c.campaign == "campaign-short")
        .unwrap();
    let stf_short = stf
        .campaigns
        .iter()
        .find(|c| c.campaign == "campaign-short")
        .unwrap();
    assert!(stf_short.wait_sum_ticks < rr_short.wait_sum_ticks);

    // Reservation debit integrity: rejected over-budget receipts must NOT count as charged!
    assert_eq!(report.reservation_ledger.seen_receipts.len(), 2);
    assert_eq!(report.reservation_ledger.debited_units, 90);
    assert_eq!(report.reservation_ledger.over_budget_rejections, 1);

    let mut ledger = ParentBudgetLedger::new("p", 50);
    assert!(ledger.record_reservation("r1", "c1", 30).unwrap());
    assert!(!ledger.record_reservation("r1", "c1", 30).unwrap()); // duplicate ignored
    assert_eq!(ledger.debited_units, 30);
    assert!(ledger.record_reservation("r2", "c2", 25).is_err()); // over budget rejected
    assert_eq!(ledger.seen_receipts.len(), 1);

    // Wrong-policy endpoint gets ZERO placements across every arm regardless of speed
    for d in &report.dispatch_comparisons {
        if let Some(&wrong_count) = d.per_endpoint_placements.get("ep-wrong-policy-ineligible") {
            assert_eq!(wrong_count, 0);
        }
        // Valid low-reward trajectory stays retained
        assert_eq!(d.valid_low_reward_retained, 1);
        assert_eq!(d.protocol_valid_tokens, d.gross_tokens);
    }

    // Heterogeneous capacity-normalized favors 64k KV endpoint over 16k KV endpoint
    let cap_norm = report
        .dispatch_comparisons
        .iter()
        .find(|d| {
            d.pool_name == "heterogeneous-rollout-pool"
                && d.policy == DispatchPolicy::CapacityNormalized
        })
        .unwrap();
    assert!(
        cap_norm.per_endpoint_placements["ep-large-fast"]
            > cap_norm.per_endpoint_placements["ep-small-slow-cold"]
    );

    // Missing capacity triggers explicit least-requests fallback
    let missing_fb = report
        .dispatch_comparisons
        .iter()
        .find(|d| d.pool_name == "missing-capacity-fallback-control")
        .unwrap();
    assert!(missing_fb.missing_capacity_fallbacks > 0);

    // Dynamo KV-affinity exercises bounded load-escape
    let dynamo = report
        .dispatch_comparisons
        .iter()
        .find(|d| d.policy == DispatchPolicy::DynamoKvAffinityReference)
        .unwrap();
    assert!(dynamo.load_escape_events > 0);
}

#[test]
fn issue5_recovery_chaoscontrol_propolis_and_revocation_cohorts() {
    let report = run_recovery_suite().unwrap();
    assert_eq!(
        report.fixture_evidence_class,
        EvidenceClass::BoundedContractHarness
    );
    assert_eq!(
        report.host_qualification_class,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.smp_mode_rejected);

    // Profile rejects SMP under exact single-step
    let bad_profile = ChaosControlProfile {
        vcpus_per_vm: 2,
        ..report.profile.clone()
    };
    assert!(bad_profile.validate().is_err());

    // Fault case invariant rejects unreached fault falsely marked passed, or quarantined marked released
    let bad_case = FaultRecoveryCase {
        case_id: "bad-unreached".into(),
        task_id: "t".into(),
        attempt_id: "a".into(),
        fence: 1,
        intended_fault: FaultPosition::BeforeDispatch,
        observed_fault_reached: false,
        owner_store_reopened: false,
        cancellation_requested: false,
        cancellation_observed: false,
        logical_fencing_applied: false,
        physical_enforcement_confirmed: false,
        grant_revoked: false,
        resource_released_confirmed: false,
        reconciliation: ReconciliationState::ConfirmedNotExecutedRetryAdmitted,
        duplicate_accepted_tasks: 0,
        stale_successor_released: false,
        premature_free_resource_declared: false,
        replay_matches_semantic_expectation: false,
    };
    assert!(bad_case.check_invariants().is_err());

    // Checkpoint format mismatch rejected
    let compat = check_checkpoint_compatibility("chaoscontrol-kvm-v1", "cloud-hypervisor-v1");
    assert!(!compat.compatible);

    // Propolis arms: cold restart != process continuity; cross-host handoff stays blocked
    let cold = report
        .propolis_arms
        .iter()
        .find(|a| a.arm == RecoveryArmKind::ColdRestart)
        .unwrap();
    assert!(!cold.process_continuity_established);
    let handoff = report
        .propolis_arms
        .iter()
        .find(|a| a.arm == RecoveryArmKind::PausedCrossHostHandoff)
        .unwrap();
    assert!(!handoff.enabled);
    assert_eq!(
        handoff.evidence_class,
        EvidenceClass::UnavailableExternalRuntime
    );

    // All 5 revocation arms present and distinct
    assert_eq!(report.revocation_cohorts.len(), 5);
    let retained = report
        .revocation_cohorts
        .iter()
        .find(|r| r.arm == RevocationCohortArm::RevocationWorkerRetained)
        .unwrap();
    assert!(retained.continued_session_handle_use_observed);
    assert!(!retained.fresh_access_observed);
}

#[test]
fn issue6_storage_sharing_protected_objects_and_recommendation() {
    let report = run_storage_suite().unwrap();
    assert_eq!(
        report.host_instrumentation_status,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.protected_object_deletion_rejected);
    assert_eq!(report.recommendation, StorageRecommendation::RetainCurrent);

    // Both cohorts present; unsupported and failed rows retained; host physical counters stay Unknown
    assert!(report
        .receipts
        .iter()
        .any(|r| r.cohort == StorageCohortKind::LogicalWorld));
    assert!(report
        .receipts
        .iter()
        .any(|r| r.cohort == StorageCohortKind::OpaqueSnapshot));
    assert!(report
        .receipts
        .iter()
        .any(|r| r.status == ReceiptRowStatus::Unsupported));
    assert!(report
        .receipts
        .iter()
        .any(|r| r.status == ReceiptRowStatus::Failed));
    assert!(report
        .receipts
        .iter()
        .all(|r| r.host_observed_physical_bytes.is_unknown_or_unsupported()));

    // Hard protected-object deletion safety check
    for cls in [
        ObjectProtectionClass::Pinned,
        ObjectProtectionClass::Reachable,
        ObjectProtectionClass::Quarantined,
    ] {
        assert!(validate_retention_plan(&[RetentionObjectEntry {
            object_id: "protected".into(),
            protection: cls,
            proposed_for_planned_deletion: true,
        }])
        .is_err());
    }
    assert!(validate_retention_plan(&[RetentionObjectEntry {
        object_id: "orphan".into(),
        protection: ObjectProtectionClass::Unreferenced,
        proposed_for_planned_deletion: true,
    }])
    .is_ok());

    // Extraction requires BOTH measured host savings >= threshold AND >= 2 credible consumers
    assert_eq!(
        evaluate_storage_recommendation(false, Some(80), 3, 30),
        StorageRecommendation::RetainCurrent
    );
    assert_eq!(
        evaluate_storage_recommendation(true, Some(50), 1, 30),
        StorageRecommendation::OptimizeInPlace
    );
    assert_eq!(
        evaluate_storage_recommendation(true, Some(50), 2, 30),
        StorageRecommendation::EvaluateSharedComponent
    );
}

#[test]
fn issue7_manifest_integrity_cohorts_and_sunshowers_ecc() {
    let report = run_manifest_validation_suite().unwrap();
    assert!(report.synthetic_reevaluation.matches_recorded_digest);
    assert!(report.controlled_adapter_valid);
    assert!(report.cohort_mismatch_rejected);
    assert!(report.declared_factor_allowed);
    assert!(report.tamper_rejected);
    assert!(report.incomplete_publication_distinguished);
    assert!(report.secret_leak_rejected);

    // Synthetic re-evaluation detects digest mismatch
    let bad_reeval =
        reevaluate_synthetic_record(&fixture::shared_serving(), "0000000000000000").unwrap();
    assert!(!bad_reeval.matches_recorded_digest);

    // Crossed run_id inside artifact rejected for BOTH pretty and compact JSON
    for crossed_bytes in [
        b"{\"run_id\": \"other-run-999\"}".to_vec(),
        b"{\"run_id\":\"other-run-999\"}".to_vec(),
    ] {
        let mut crossed_manifest = report.manifest.clone();
        crossed_manifest.artifact_sha256.insert(
            "adapter-record.json".into(),
            systems_lab::sha256::sha256_hex(&crossed_bytes),
        );
        let mut crossed_files = BTreeMap::new();
        crossed_files.insert("adapter-record.json".into(), crossed_bytes);
        assert!(validate_artifact_bundle(&crossed_manifest, &crossed_files, Some(b"")).is_err());
    }
    let dummy_files = BTreeMap::from([(
        "adapter-record.json".to_string(),
        b"{\"run_id\":\"other-run-999\"}".to_vec(),
    )]);

    // Non-empty COMPLETE marker rejected
    assert!(validate_artifact_bundle(&report.manifest, &dummy_files, Some(b"x")).is_err());

    // Manifest with wrong schema or missing COMPLETE inconsistency rejected
    let mut bad_manifest = report.manifest.clone();
    bad_manifest.schema = "systems-lab.manifest.v999".into();
    assert!(validate_manifest(&bad_manifest).is_err());

    let mut inconsistent = report.manifest.clone();
    inconsistent.complete_marker_present = false;
    inconsistent.publication_state = PublicationState::CompleteWithAllTasksSucceeded;
    assert!(validate_manifest(&inconsistent).is_err());

    // Cohort compatibility checks
    let mut other_cohort = report.manifest.cohort.clone();
    other_cohort.preparation = PreparationMode::DeclaredWarm;
    assert!(validate_cohort_compatibility(
        &report.manifest.cohort,
        &other_cohort,
        &BTreeSet::new()
    )
    .is_err());
    assert!(validate_cohort_compatibility(
        &report.manifest.cohort,
        &other_cohort,
        &BTreeSet::from(["preparation".to_string()])
    )
    .is_ok());

    // Anti-leak and bounded-size checks
    assert!(scan_for_forbidden_content("x", "/home/user/repo").is_err());
    assert!(scan_for_forbidden_content("x", "ghp_1234567890").is_err());
    let oversized = "a".repeat(systems_lab::evidence::MAX_LOG_BYTES + 1);
    assert!(scan_for_forbidden_content("huge.log", &oversized).is_err());

    // Sunshowers ECC fixtures: all 6 valid, host/device separated, bad records rejected
    let ecc = memory_integrity_fixtures();
    assert_eq!(ecc.len(), 6);
    assert!(ecc
        .iter()
        .any(|r| r.affected_domain == MemoryDomain::HostMemory));
    assert!(ecc
        .iter()
        .any(|r| r.affected_domain == MemoryDomain::DeviceMemory));
    assert!(ecc
        .iter()
        .any(|r| r.reported_enabled_mode == MemoryEnabledMode::NotEstablished));
    assert!(ecc
        .iter()
        .any(|r| r.corrected_errors.is_explicitly_reported_error()));

    let mut bad_ecc = ecc[1].clone();
    bad_ecc.driver_presence_sufficient = true;
    assert!(bad_ecc.validate().is_err());

    let mut dropped_ecc = ecc[4].clone();
    dropped_ecc.run_retained_in_population = false;
    assert!(dropped_ecc.validate().is_err());

    let mut decreasing_measured = ecc[1].clone();
    decreasing_measured.corrected_errors = ErrorCounterObservation::Measured { pre: 5, post: 2 };
    assert!(decreasing_measured.validate().is_err());
}
