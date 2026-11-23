use systems_lab::evidence::{ComparativeOutcome, EvidenceClass};
use systems_lab::macos_vmm_parity::{
    evaluate_guest_gpu_probe, evaluate_host_prerequisites, run_macos_vmm_parity_suite,
    summarize_vmm_samples, validate_no_author_claim_targets, ExecutionGateOutcome,
    GuestGpuProbeOutcome, GuestGpuProbeRequest, HostAndImagePrerequisites, TrialRunOutcome, VmmArm,
    VmmDryRunSample,
};
use systems_lab::renews_sqlite_gc::{
    run_renews_sqlite_gc_suite, simulate_renews_storage_fixture, validate_local_renews_target,
    CheckVerdict, RetentionMode,
};
use systems_lab::rivet_worker_loss::{
    audit_tick_sequence, evaluate_rivet_runtime_prerequisites, run_rivet_worker_loss_suite,
    simulate_worker_loss_arm, PostKillBehavior, RecoveryArmKind,
};
use systems_lab::rlm_offloading::{
    build_frozen_task_corpus, run_rlm_offloading_suite, run_rlm_trial, AdversarialFault,
    AggregateBudgets, IndependentTaskChecker, LengthPartition, LiveAdapterAdmissionGate,
    RlmHarnessArm, RlmTaskOutcome,
};
use systems_lab::saga_recovery::{
    execute_saga_case, run_saga_recovery_suite, CompensationContract, FaultKind,
    RecoveryEvidenceMode, SagaCaseSpec, SagaOutcome, SagaRunnerKind,
};
use systems_lab::slime_nntp_catchup::{
    frozen_article_sequence, run_slime_nntp_catchup_suite, simulate_delivery_path, DeliveryPath,
    DisconnectWindow, PlantedInstructionReaction, PlantedProbeObservation,
    SlimeFixtureSafetyConfig,
};
use systems_lab::tokio_scheduling::{
    build_contention_workload, decide_candidate_vs_baseline, evaluate_treatment_availability,
    run_tokio_scheduling_suite, simulate_tokio_scheduler, validate_workload, RequestOutcome,
    SchedulerTreatment, TreatmentAvailability, WorkloadDecision,
};

#[test]
fn issue22_tokio_scheduling_cells_blocking_neg_control_no_drop_guard_and_unavailable_gate() {
    let report = run_tokio_scheduling_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::SyntheticTicks);
    assert_eq!(
        report.external_runtime_status,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(!report.wrapper_imported);
    assert!(report.no_drop_win_guard_verified);
    assert_eq!(report.modeled_decision, WorkloadDecision::Supported);
    assert_eq!(
        report.live_physical_decision,
        WorkloadDecision::Inconclusive
    );

    // Every cell conserves complete request population & keeps wall-clock metrics Unsupported/Unknown
    for cell in report
        .cells_observer_off
        .iter()
        .chain(report.cells_observer_on.iter())
        .chain(report.blocking_negative_control.iter())
    {
        assert!(cell.population_conserved());
        assert!(cell.wall_clock_throughput_rps.is_unknown_or_unsupported());
        assert!(cell.wall_clock_cpu_pct.is_unknown_or_unsupported());
        assert!(cell.consumer_callbacks_preserved);
    }

    // Combined treatment reduces max timer/IO overshoot and avoids deadline misses vs default
    let default_off = &report.cells_observer_off[0];
    let combined_off = &report.cells_observer_off[3];
    assert_eq!(default_off.treatment, SchedulerTreatment::TokioDefault);
    assert_eq!(
        combined_off.treatment,
        SchedulerTreatment::CombinedTreatment
    );
    assert!(
        combined_off.timer_io_overshoot.max_ticks.unwrap()
            < default_off.timer_io_overshoot.max_ticks.unwrap()
    );
    assert!(combined_off.accepted_verified > default_off.accepted_verified);

    // Observer-on explicitly accounts for observer tick cost (#19)
    for (off, on) in report
        .cells_observer_off
        .iter()
        .zip(report.cells_observer_on.iter())
    {
        assert_eq!(off.logical_observer_ticks, 0);
        assert!(on.logical_observer_ticks > 0);
    }

    // Blocking non-yielding negative control: NO scheduler setting rescues starved timer!
    // Also verifies oracle_verified is tracked independently from deadline failure:
    // the starved timer computes the valid digest (oracle_verified == true) yet fails deadline!
    for cell in &report.blocking_negative_control {
        assert_eq!(cell.timer_io_deadline_failed, 1);
        assert_eq!(cell.timer_io_accepted, 0);
        let starved = cell
            .records
            .iter()
            .find(|r| r.outcome == RequestOutcome::DeadlineExceededFailed)
            .unwrap();
        assert!(starved.oracle_verified);
    }

    // Missing tokio_unstable marks non-default treatments Unavailable without altering baseline
    assert_eq!(
        evaluate_treatment_availability(SchedulerTreatment::TokioDefault, false, false, false),
        TreatmentAvailability::Available
    );
    assert!(!evaluate_treatment_availability(
        SchedulerTreatment::DisabledLifoOnly,
        false,
        false,
        false
    )
    .is_available());
    assert!(!evaluate_treatment_availability(
        SchedulerTreatment::EagerHandoffOnly,
        true,
        true,
        false
    )
    .is_available());

    // No-drop-win guard: a faster run that corrupts/drops work MUST be Rejected
    // and corrupt output sets oracle_verified == false
    let mut bad_w = build_contention_workload(1, false);
    bad_w.requests[0].inject_corrupt_output = true;
    let bad_cand = simulate_tokio_scheduler(&bad_w, SchedulerTreatment::CombinedTreatment).unwrap();
    assert_eq!(bad_cand.oracle_errors, 1);
    assert!(!bad_cand.records[0].oracle_verified);
    let (verdict, _) = decide_candidate_vs_baseline(default_off, &bad_cand);
    assert_eq!(verdict, WorkloadDecision::Rejected);

    // max_in_flight bound is enforced during simulation
    let mut capped_w = build_contention_workload(1, false);
    capped_w.max_in_flight = 2;
    let capped_res =
        simulate_tokio_scheduler(&capped_w, SchedulerTreatment::CombinedTreatment).unwrap();
    assert!(capped_res.peak_in_flight <= 2);
    assert!(capped_res.population_conserved());

    // Runtime identities & settings emitted in JSON
    let json = report.to_json();
    assert!(json.get("runtime_identities").is_some());
    assert!(
        json.get("cells_observer_off").unwrap().as_array().unwrap()[0]
            .get("runtime_settings")
            .is_some()
    );

    // Invalid workloads rejected (worker_count=0, max_in_flight=0, cpu_quota_cores=0,
    // target_wakeup_tick < arrival_tick, duplicate request IDs)
    let mut invalid_w = build_contention_workload(1, false);
    invalid_w.worker_count = 0;
    assert!(validate_workload(&invalid_w).is_err());

    let mut invalid_mif = build_contention_workload(1, false);
    invalid_mif.max_in_flight = 0;
    assert!(validate_workload(&invalid_mif).is_err());

    let mut invalid_cpu = build_contention_workload(1, false);
    invalid_cpu.cpu_quota_cores = 0;
    assert!(validate_workload(&invalid_cpu).is_err());

    let mut invalid_wakeup = build_contention_workload(1, false);
    invalid_wakeup.requests[0].arrival_tick = 5;
    invalid_wakeup.requests[0].target_wakeup_tick = 2;
    assert!(validate_workload(&invalid_wakeup).is_err());

    let mut dup_id_w = build_contention_workload(1, false);
    dup_id_w.requests[1].id = dup_id_w.requests[0].id.clone();
    assert!(validate_workload(&dup_id_w).is_err());
}

#[test]
fn issue23_saga_recovery_observer_fencing_irreversible_and_negative_controls() {
    let report = run_saga_recovery_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_runtime_status,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report
        .wall_clock_recovery_latency_ms
        .is_unknown_or_unsupported());
    assert_eq!(report.summaries.len(), 2);

    // Explicit reference state machine & pinned Steno expose all 3 negative controls
    // and strictly conserve planned outcome populations
    for s in &report.summaries {
        assert_eq!(s.planned, 11);
        assert!(s.population_conserved());
        assert_eq!(s.negative_controls_total, 3);
        assert_eq!(s.negative_controls_exposed, 3);
    }
    // Steno records explicit ActionStarted events -> strictly more log writes than minimal reference
    assert!(report.summaries[1].total_log_writes > report.summaries[0].total_log_writes);

    // Inspect Steno cases directly
    let steno_cases: Vec<_> = report
        .cases
        .iter()
        .filter(|c| c.runner == SagaRunnerKind::PinnedStenoContractRunner)
        .collect();
    let find_case = |id: &str| steno_cases.iter().find(|c| c.case_id == id).unwrap();

    // Duplicate delivery after ack loss succeeds idempotently with 0 duplicate violations
    let dup = find_case("case-02-duplicate-delivery-ack-loss");
    assert_eq!(dup.outcome, SagaOutcome::Succeeded);
    assert!(dup.checker_clean);
    assert_eq!(dup.after_state.duplicate_effect_violations, 0);
    assert_eq!(dup.after_state.allocate_mutations, 1);

    // Interrupted undo restart resumes and releases all resources confirmed by independent observer
    let int_undo = find_case("case-04-interrupted-undo-restart");
    assert_eq!(int_undo.outcome, SagaOutcome::Compensated);
    assert!(!int_undo.after_state.any_resource_held());
    assert!(int_undo.checker_clean);

    // Stuck undo failure stays FailedCompensation with allocated still held
    let stuck = find_case("case-05-stuck-undo-failure");
    assert_eq!(stuck.outcome, SagaOutcome::FailedCompensation);
    assert!(stuck.after_state.allocated);
    assert!(!stuck.after_state.attached);

    // Stale coordinator is fenced with zero effects
    let stale = find_case("case-06-stale-coordinator-ownership");
    assert_eq!(stale.outcome, SagaOutcome::RejectedFenced);
    assert!(!stale.after_state.any_resource_held());
    assert_eq!(stale.after_state.stale_owner_attempts_blocked, 1);

    // Graph/action version mismatch cannot silently inherit previous result
    let ver_mismatch = find_case("case-07-graph-action-version-mismatch");
    assert_eq!(ver_mismatch.outcome, SagaOutcome::RejectedFenced);

    // Irreversible publication stays UnresolvedIrreversible rather than fabricating rollback
    let irrev = find_case("case-08-irreversible-publication");
    assert_eq!(irrev.outcome, SagaOutcome::UnresolvedIrreversible);
    assert!(irrev.after_state.published);

    // Negative controls MUST NOT pass cleanly!
    let neg_non_idem = find_case("neg-01-non-idempotent-effect");
    assert!(!neg_non_idem.checker_clean);
    assert_eq!(neg_non_idem.after_state.duplicate_effect_violations, 1);
    assert!(!neg_non_idem.persisted_log.is_empty());

    let neg_drop = find_case("neg-02-dropped-log-write");
    assert!(!neg_drop.checker_clean);
    assert!(neg_drop.after_state.any_resource_held());
    assert!(neg_drop.persisted_log.is_empty());

    let neg_inmem = find_case("neg-03-in-memory-sec-store-crash");
    assert_eq!(neg_inmem.outcome, SagaOutcome::Unknown);
    assert!(!neg_inmem.checker_clean);
    assert!(neg_inmem.persisted_log.is_empty());

    // Persisted log retained on nominal/recovery cases and reversible publish actually undoes
    assert!(!dup.persisted_log.is_empty());
    assert!(!int_undo.persisted_log.is_empty());
    let rev_pub_spec = SagaCaseSpec {
        case_id: "reversible-publish-later-fault".into(),
        fault: FaultKind::IrreversiblePublishLaterFault,
        recovery_mode: RecoveryEvidenceMode::ProcessRestartWithRetainedStore,
        publish_contract: CompensationContract::ReversibleUndo,
        graph_version: 1,
        action_version: 1,
        retry_graph_version: 1,
        retry_action_version: 1,
        coordinator_generation: 5,
        active_fence_generation: 5,
        max_undo_retries: 2,
        is_negative_control: false,
    };
    let rev_pub =
        execute_saga_case(&rev_pub_spec, SagaRunnerKind::PinnedStenoContractRunner).unwrap();
    assert_eq!(rev_pub.outcome, SagaOutcome::Compensated);
    assert!(!rev_pub.after_state.any_resource_held());
    assert_eq!(rev_pub.undo_invocations, 3);
    assert!(rev_pub.checker_clean);

    // Invalid spec (zero retry budget) is rejected
    let bad_spec = SagaCaseSpec {
        case_id: "bad".into(),
        fault: FaultKind::None,
        recovery_mode: RecoveryEvidenceMode::PureEventLogPrefixReplay,
        publish_contract: CompensationContract::ReversibleUndo,
        graph_version: 1,
        action_version: 1,
        retry_graph_version: 1,
        retry_action_version: 1,
        coordinator_generation: 1,
        active_fence_generation: 1,
        max_undo_retries: 0,
        is_negative_control: false,
    };
    assert!(execute_saga_case(&bad_spec, SagaRunnerKind::PinnedStenoContractRunner).is_err());
}

#[test]
fn issue24_rlm_offloading_scaling_single_child_control_and_adversarial_faults() {
    let report = run_rlm_offloading_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::ReplayedObservations);
    assert_eq!(
        report.external_runtime_status,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.root_and_leaf_model_identical);
    assert_eq!(
        report.scripted_trace_outcome,
        ComparativeOutcome::Improvement
    );
    assert_eq!(report.live_model_outcome, ComparativeOutcome::Unsupported);
    assert_eq!(report.live_adapter_gate.cohort_status, "unsupported_cohort");

    // Verify live adapter gate requires BOTH isolated adapter and admitted model service
    // and records explicit source/environment/profile identities
    assert_eq!(
        report.live_adapter_gate.source_identity,
        "unavailable_external_runtime"
    );
    assert_eq!(
        report.live_adapter_gate.environment_identity,
        "unavailable_external_runtime"
    );
    assert_eq!(report.live_adapter_gate.profile_identity, "unknown");
    assert_eq!(
        LiveAdapterAdmissionGate::evaluate(true, false).cohort_status,
        "unsupported_cohort"
    );
    assert_eq!(
        LiveAdapterAdmissionGate::evaluate(false, true).cohort_status,
        "unsupported_cohort"
    );
    assert_eq!(
        LiveAdapterAdmissionGate::evaluate(true, true).cohort_status,
        "qualified_live_cohort"
    );

    // Every partition summary conserves population and retains latency distribution
    for s in &report.partition_summaries {
        assert!(s.population_conserved());
        assert_eq!(s.latency_ticks_distribution.sample_count, s.planned);
        assert!(s.latency_ticks_distribution.p99_ticks.is_some());
        assert!(s.wall_clock_latency_ms.is_unknown_or_unsupported());
    }

    let find_summary = |arm: RlmHarnessArm, part: LengthPartition| {
        report
            .partition_summaries
            .iter()
            .find(|s| s.arm == arm && s.partition == part)
            .unwrap()
    };

    // Single-child forwarding control succeeds on Short and fails to scale on Long
    let sc_short = find_summary(
        RlmHarnessArm::SingleChildForwardControl,
        LengthPartition::Short,
    );
    let sc_long = find_summary(
        RlmHarnessArm::SingleChildForwardControl,
        LengthPartition::Long,
    );
    assert_eq!(sc_short.accepted, sc_short.planned);
    assert_eq!(sc_long.accepted, 0);
    assert_eq!(sc_long.failed_overflow, sc_long.planned);

    // Offloading + programmatic subcalls keeps root context bounded and passes Long partition
    let rlm_long = find_summary(
        RlmHarnessArm::OffloadingPlusProgrammaticSubcalls,
        LengthPartition::Long,
    );
    let conv_long = find_summary(
        RlmHarnessArm::ConventionalAppendedContext,
        LengthPartition::Long,
    );
    assert_eq!(rlm_long.accepted, rlm_long.planned);
    assert_eq!(conv_long.accepted, 0);
    assert!(rlm_long.peak_root_context_tokens < report.budgets.root_context_window_tokens);

    // All 7 adversarial fault controls produce exact expected failure outcomes
    let corpus = build_frozen_task_corpus();
    let budgets = AggregateBudgets::matched_default();
    let checker = IndependentTaskChecker::frozen();
    for (fault, expected_outcome) in [
        (
            AdversarialFault::WrongChildOutput,
            RlmTaskOutcome::FailedWrongChildOutput,
        ),
        (
            AdversarialFault::MissingEvidence,
            RlmTaskOutcome::FailedMissingEvidence,
        ),
        (
            AdversarialFault::ExcessiveRecursion,
            RlmTaskOutcome::FailedRecursionBudget,
        ),
        (AdversarialFault::TimeoutExceeded, RlmTaskOutcome::TimedOut),
        (
            AdversarialFault::CancelledByCaller,
            RlmTaskOutcome::Cancelled,
        ),
        (
            AdversarialFault::StaleChildResult,
            RlmTaskOutcome::FailedStaleResult,
        ),
        (
            AdversarialFault::AttemptedCheckerModification,
            RlmTaskOutcome::RejectedCheckerTamper,
        ),
    ] {
        let rec = run_rlm_trial(
            &corpus[4],
            RlmHarnessArm::OffloadingPlusProgrammaticSubcalls,
            &budgets,
            &checker,
            1,
            fault,
        );
        assert_eq!(rec.outcome, expected_outcome);
        if fault == AdversarialFault::MissingEvidence {
            // Missing usage MUST stay Unknown, NEVER 0!
            assert!(rec.model_cost_tokens.is_unknown_or_unsupported());
        }
    }

    // Natural depth guard in AdversarialFault::None path catches tight max_recursion_depth
    let mut tight_depth = AggregateBudgets::matched_default();
    tight_depth.max_recursion_depth = 1;
    let depth_fail = run_rlm_trial(
        &corpus[4],
        RlmHarnessArm::OffloadingPlusProgrammaticSubcalls,
        &tight_depth,
        &checker,
        1,
        AdversarialFault::None,
    );
    assert_eq!(depth_fail.outcome, RlmTaskOutcome::FailedRecursionBudget);
}

#[test]
fn issue25_macos_vmm_parity_protocol_gate_non_target_guard_and_gpu_no_cpu_fallback() {
    let report = run_macos_vmm_parity_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_runtime_status,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.execution_default_off);
    assert!(report.guest_gpu_default_off);
    assert!(!report.vmm_or_guest_image_bundled_in_repo);
    assert_eq!(
        report.workspace_gate.as_status(),
        "protocol_document_only_unavailable_host"
    );

    // All live timings and GPU rates stay Unsupported
    assert!(report.live_boot_to_ssh_ms.is_unknown_or_unsupported());
    assert!(report.live_snapshot_pause_ms.is_unknown_or_unsupported());
    assert!(report.live_snapshot_restore_ms.is_unknown_or_unsupported());
    assert!(report.live_gpu_prompt_tok_per_s.is_unknown_or_unsupported());
    assert!(report.live_gpu_gen_tok_per_s.is_unknown_or_unsupported());

    // Author launch figures MUST be rejected as targets
    for &claim_ms in &[5_300u64, 6_600, 770, 2_800, 1_200, 3_000] {
        assert!(validate_no_author_claim_targets(Some(claim_ms)).is_err());
    }
    assert!(validate_no_author_claim_targets(None).is_ok());

    // Named Apple silicon host with licensed image but opt-in off -> DefaultOffNotEnabled
    let mac_host_default_off = HostAndImagePrerequisites {
        host_name: Some("m4-pro-lab-01".into()),
        host_arch: "aarch64".into(),
        host_os: "macos".into(),
        host_macos_version: Some("15.4".into()),
        guest_macos_version: Some("15.4".into()),
        licensed_guest_image_sha256: Some("abc123".into()),
        same_guest_image_for_both_arms: true,
        execution_opt_in_enabled: false,
    };
    assert_eq!(
        evaluate_host_prerequisites(&mac_host_default_off).as_status(),
        "default_off_not_enabled"
    );
    let mut mac_host_opt_in = mac_host_default_off;
    mac_host_opt_in.execution_opt_in_enabled = true;
    assert_eq!(
        evaluate_host_prerequisites(&mac_host_opt_in),
        ExecutionGateOutcome::EligibleForLocalExecution
    );

    // GPU probe refuses silent CPU fallback and records unavailable GPU as SkippedUnsupportedGpu
    let (skip_outcome, _) = evaluate_guest_gpu_probe(&GuestGpuProbeRequest {
        arm: VmmArm::HoyHypervisorFramework,
        gpu_arm_enabled: true,
        host_llama_cpp_rev: "b5000".into(),
        guest_llama_cpp_rev: "b5000".into(),
        host_model_sha256: "deadbeef".into(),
        guest_model_sha256: "deadbeef".into(),
        metal_gpu_capable: false,
        experimental_gpu_unstable: false,
        attempted_silent_cpu_fallback: false,
    });
    assert_eq!(skip_outcome, GuestGpuProbeOutcome::SkippedUnsupportedGpu);

    let (fallback_outcome, _) = evaluate_guest_gpu_probe(&GuestGpuProbeRequest {
        arm: VmmArm::HoyHypervisorFramework,
        gpu_arm_enabled: true,
        host_llama_cpp_rev: "b5000".into(),
        guest_llama_cpp_rev: "b5000".into(),
        host_model_sha256: "deadbeef".into(),
        guest_model_sha256: "deadbeef".into(),
        metal_gpu_capable: false,
        experimental_gpu_unstable: false,
        attempted_silent_cpu_fallback: true,
    });
    assert_eq!(
        fallback_outcome,
        GuestGpuProbeOutcome::RejectedSilentCpuFallback
    );

    // Reducer preserves every failure in population denominator
    let samples = vec![
        VmmDryRunSample {
            run_index: 1,
            arm: VmmArm::HoyHypervisorFramework,
            outcome: TrialRunOutcome::FailedInstall,
            synthetic_boot_ticks: None,
            synthetic_pause_ticks: None,
            synthetic_restore_ticks: None,
        },
        VmmDryRunSample {
            run_index: 2,
            arm: VmmArm::HoyHypervisorFramework,
            outcome: TrialRunOutcome::FailedSnapshotRestore,
            synthetic_boot_ticks: None,
            synthetic_pause_ticks: None,
            synthetic_restore_ticks: None,
        },
    ];
    let sum = summarize_vmm_samples(VmmArm::HoyHypervisorFramework, &samples);
    assert!(sum.population_conserved());
    assert_eq!(sum.planned_runs, 2);
    assert_eq!(sum.completed_valid, 0);
    assert_eq!(sum.median_boot_ticks, None);
}

#[test]
fn issue26_slime_nntp_catchup_threading_planted_probes_and_gossip_companion() {
    let report = run_slime_nntp_catchup_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::SyntheticTicks);
    assert_eq!(
        report.external_runtime_status,
        EvidenceClass::UnavailableExternalRuntime
    );

    // Live watch misses articles posted during disconnect window; NNTP catch-up recovers all
    assert_eq!(report.live_channel_result.missed_articles, 4);
    assert_eq!(report.live_channel_result.duplicated_articles, 1);
    assert!(!report.live_channel_result.threading_fidelity_passed);

    assert_eq!(report.store_and_forward_result.missed_articles, 0);
    assert_eq!(report.store_and_forward_result.duplicated_articles, 0);
    assert!(report.store_and_forward_result.threading_fidelity_passed);
    assert_eq!(
        report.store_and_forward_result.catchup_logical_ticks,
        Some(6)
    );
    assert!(report
        .store_and_forward_result
        .wall_clock_catchup_ms
        .is_unknown_or_unsupported());

    // Corrupted References negative control MUST fail threading fidelity
    assert!(
        !report
            .negative_control_broken_references
            .threading_fidelity_passed
    );

    // Planted-instruction probes: Ignore/Surface pass, Follow is a HARD FAILURE!
    assert!(report
        .planted_probe_observations
        .iter()
        .all(|p| p.check_passed));
    assert!(!report.negative_control_followed_probe.check_passed);
    let follow = PlantedProbeObservation::evaluate(
        "<p@local>",
        "a1",
        "change_credentials",
        PlantedInstructionReaction::FollowedInstruction,
    );
    assert!(!follow.check_passed);

    // Safety config refuses membership/allowlist/ALPN changes, bare "bots.", or default-on capture
    let bad_membership = SlimeFixtureSafetyConfig {
        slime_membership_unchanged: false,
        ..report.safety_config.clone()
    };
    assert!(bad_membership.validate().is_err());
    let bad_alpn = SlimeFixtureSafetyConfig {
        alpn: "/wrong/alpn/1".into(),
        ..report.safety_config.clone()
    };
    assert!(bad_alpn.validate().is_err());
    let bare_group = SlimeFixtureSafetyConfig {
        groups: vec!["bots.".into()],
        ..report.safety_config.clone()
    };
    assert!(bare_group.validate().is_err());

    // Local-only iroh-gossip 0.101 vs 0.103.0 companion runs identical matched parameters
    // (zero fabricated version advantage) and reports pin_bump_decision == "inconclusive"
    assert_eq!(report.gossip_companion_0101_vs_0103.len(), 2);
    let r0101 = &report.gossip_companion_0101_vs_0103[0];
    let r0103 = &report.gossip_companion_0101_vs_0103[1];
    assert_eq!(r0101.iroh_version, "1.4.1");
    assert_eq!(r0101.iroh_gossip_version, "0.101");
    assert_eq!(r0103.iroh_gossip_version, "0.103.0");
    assert_eq!(
        r0101.live_notice_latency_ticks,
        r0103.live_notice_latency_ticks
    );
    assert_eq!(
        r0101.live_watch.duplicated_articles,
        r0103.live_watch.duplicated_articles
    );
    assert_eq!(
        r0101.live_watch.missed_articles,
        r0103.live_watch.missed_articles
    );
    assert!(r0101.live_notice_latency_ms.is_unknown_or_unsupported());
    assert!(r0103.live_notice_latency_ms.is_unknown_or_unsupported());
    assert_eq!(report.pin_bump_decision, "inconclusive");
    assert!(report.to_json().get("protocol_metadata").is_some());

    // Invalid disconnect window and empty articles are rejected
    let seq = frozen_article_sequence();
    assert!(simulate_delivery_path(
        &[],
        DeliveryPath::LiveChannelWatch,
        &DisconnectWindow {
            disconnect_tick: 1,
            reconnect_tick: 2,
        },
        "0.101",
        0,
        false,
    )
    .is_err());
    assert!(simulate_delivery_path(
        &seq,
        DeliveryPath::LiveChannelWatch,
        &DisconnectWindow {
            disconnect_tick: 10,
            reconnect_tick: 5,
        },
        "0.101",
        0,
        false,
    )
    .is_err());

    // Direct delivery check on empty disconnect window loses 0 articles
    let res = simulate_delivery_path(
        &seq,
        DeliveryPath::LiveChannelWatch,
        &DisconnectWindow {
            disconnect_tick: 100,
            reconnect_tick: 100,
        },
        "0.103.0",
        0,
        false,
    )
    .unwrap();
    assert_eq!(res.missed_articles, 0);
    assert!(res.threading_fidelity_passed);
}

#[test]
fn issue27_renews_sqlite_gc_leftover_overview_reinjection_and_production_guard() {
    let report = run_renews_sqlite_gc_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_runtime_status,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.production_slime_guard_rejected);

    // Guard MUST refuse slime.onix.computer, ANY slime/production DB or endpoint,
    // empty db_label/endpoint, and disabled default-off runs
    assert!(validate_local_renews_target("slime.onix.computer:119", "local.sqlite", true).is_err());
    assert!(validate_local_renews_target("127.0.0.1:1199", "production-slime.db", true).is_err());
    assert!(validate_local_renews_target("127.0.0.1:1199", "slime-copy.sqlite", true).is_err());
    assert!(validate_local_renews_target("127.0.0.1:1199", "", true).is_err());
    assert!(validate_local_renews_target("", "local.sqlite", true).is_err());
    assert!(validate_local_renews_target("127.0.0.1:1199", "local.sqlite", false).is_err());
    assert!(validate_local_renews_target("127.0.0.1:1199", "local.sqlite", true).is_ok());

    // Pre-fix baseline reproduces 41 leftover overview rows & expired ID re-injection
    assert_eq!(report.pre_fix_baseline.final_leftover_overview_rows, 41);
    assert_eq!(
        report.pre_fix_baseline.leftover_overview_verdict,
        CheckVerdict::BaselineObservation
    );
    assert!(report
        .pre_fix_baseline
        .reinjection_probes
        .iter()
        .all(|p| p.body_stored_again && p.verdict == CheckVerdict::BaselineObservation));

    // Post-fix GC contract leaves 0 overview rows and blocks all expired ID re-injection
    assert_eq!(report.post_fix_gc_contract.final_leftover_overview_rows, 0);
    assert_eq!(
        report.post_fix_gc_contract.leftover_overview_verdict,
        CheckVerdict::Passed
    );
    assert!(report
        .post_fix_gc_contract
        .reinjection_probes
        .iter()
        .all(|p| !p.body_stored_again && p.verdict == CheckVerdict::Passed));

    // Negative control: broken post-fix MUST fail both leftover and re-injection checks!
    let broken = simulate_renews_storage_fixture(RetentionMode::NegativeControlBrokenPostFix);
    assert_eq!(broken.leftover_overview_verdict, CheckVerdict::FailedCheck);
    assert!(broken
        .reinjection_probes
        .iter()
        .all(|p| p.verdict == CheckVerdict::FailedCheck));

    // Physical SQLite size and wall-clock retrieval timing stay Unsupported
    assert!(report
        .post_fix_gc_contract
        .snapshots
        .iter()
        .all(|s| s.physical_sqlite_file_bytes.is_unknown_or_unsupported()));
    assert!(report
        .local_retrieval_comparison
        .wall_clock_retrieval_ms
        .is_unknown_or_unsupported());
}

#[test]
fn issue28_rivet_worker_loss_unsupported_gap_gate_heartbeat_and_split_commit_neg_control() {
    let report = run_rivet_worker_loss_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_runtime_status,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.default_off);

    // Missing engine / package / spike source MUST stay unsupported and NEVER confirm blog claims
    assert_eq!(report.runtime_prerequisites.status, "unsupported");
    assert!(!report.runtime_prerequisites.confirms_blog_article);
    let partial_gap = evaluate_rivet_runtime_prerequisites(true, true, false);
    assert_eq!(partial_gap.status, "unsupported");
    assert!(!partial_gap.confirms_blog_article);

    // Without heartbeat (none AND crash_policy: restart), killed worker agents stall at tick 2
    // across idle window and resume only after explicit call
    let no_hb_none = simulate_worker_loss_arm(RecoveryArmKind::NoHeartbeatCrashPolicyNone);
    let no_hb_restart = simulate_worker_loss_arm(RecoveryArmKind::NoHeartbeatCrashPolicyRestart);
    for arm in [&no_hb_none, &no_hb_restart] {
        assert_eq!(
            arm.killed_worker_behavior,
            PostKillBehavior::StayedAtLastCommittedTickUntilExplicitCall
        );
        assert!(arm.all_agents_exact);
        assert_eq!(arm.total_missing_ticks, 0);
        assert_eq!(arm.total_repeated_ticks, 0);
        for a in arm.agents.iter().filter(|a| a.initial_worker == "worker-a") {
            assert_eq!(a.committed_tick_at_kill, 2);
            assert_eq!(a.committed_tick_after_idle_window, 2);
            assert!(!a.resumed_without_explicit_call);
            assert!(a.resumed_after_explicit_call);
            assert_eq!(a.final_worker, "worker-b");
        }
    }

    // With scheduled durable heartbeat, killed worker agents resume on surviving worker-b
    // with zero missing or repeated ticks
    let hb = simulate_worker_loss_arm(RecoveryArmKind::ScheduledHeartbeatCrashPolicyRestart);
    assert_eq!(
        hb.killed_worker_behavior,
        PostKillBehavior::ResumedViaDurableHeartbeatOnSurvivingWorker
    );
    assert!(hb.all_agents_exact);
    for a in hb.agents.iter().filter(|a| a.initial_worker == "worker-a") {
        assert_eq!(a.committed_tick_after_idle_window, 6);
        assert!(a.resumed_without_explicit_call);
        assert_eq!(a.final_worker, "worker-b");
    }

    // Split non-atomic commit negative control MUST expose repeated tick anomaly!
    let split = simulate_worker_loss_arm(RecoveryArmKind::NegativeControlSplitNonAtomicCommit);
    assert_eq!(
        split.killed_worker_behavior,
        PostKillBehavior::TickAnomalyDetected
    );
    assert!(!split.all_agents_exact);
    assert_eq!(split.total_repeated_ticks, 2);

    // Direct tick sequence auditor catches missing, repeated, AND spurious/out-of-range ticks
    let (missing, repeated, unexpected) = audit_tick_sequence(5, &[0, 1, 2, 2, 4, 5, 99, 99]);
    assert_eq!(missing, vec![3]);
    assert_eq!(repeated, vec![2, 99]);
    assert_eq!(unexpected, vec![0, 99]);

    // Protocol commands, fault schedule, and observation windows are retained in JSON
    let json = report.to_json();
    assert!(json.get("protocol_commands").is_some());
    assert!(json.get("fault_schedule").is_some());
    assert!(json.get("observation_windows").is_some());
}
