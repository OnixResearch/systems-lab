use systems_lab::causal_backpressure::{
    run_causal_backpressure_suite, simulate_backpressure_scenario, verify_credit_ledger,
    AggregateCaps, BackpressureArm, CreditLedgerEvent, LedgerOpKind,
};
use systems_lab::cgroup_isolation::{
    classify_parent_state, classify_termination_cause, evaluate_resource_hint,
    run_cgroup_isolation_suite, CgroupArm, MatchedAggregateCgroupBudget, ParentStateOutcome,
    ResourceHintProposal, TerminationCause,
};
use systems_lab::ebpf_bundles::{
    evaluate_bundle_admission, run_ebpf_bundles_suite, validate_event_wire_layout,
    BundleAdmissionRequest, BundleExecutionOutcome, ControllerProfile, DecodedProbeEvent,
    KernelFeatureMatrixCell, LayoutBoundaryKind,
};
use systems_lab::evidence::{ComparativeOutcome, EvidenceClass};
use systems_lab::hubris_supervision::{
    check_hubris_ipc_call, run_hubris_supervision_suite, validate_humility_hif_dump,
    DebugDumpValidation, FirmwareTestStatus, IpcCheckOutcome, QualificationStageStatus,
    RestartTriggerKind,
};
use systems_lab::json::parse_json;
use systems_lab::live_assertions::{
    check_authority_fence, evaluate_snapshot_delta_freshness, matches_subscription_pattern,
    run_live_assertions_suite, simulate_coordination_arm, standard_workload, AssertionIdentity,
    AssertionRecord, AuthoritativeGrant, CoordinationArm, DisappearanceCause, ObservationFreshness,
    ProtocolEvent, StaleAuthorityAction, WireViolationKind,
};
use systems_lab::postmortem_tokio::{
    run_postmortem_tokio_suite, validate_core_capture, CaptureValidationStatus, DiagnosticToolArm,
    ExpectedTaskState,
};
use systems_lab::probe_overhead::{
    reconcile_tokio_dtrace_stream, run_probe_overhead_suite, run_usdt_disabled_negative_control,
    AttachMode, ProbeArmKind, ProbeObservationStatus, TokioDtraceEvent, TokioDtraceEventKind,
};
use systems_lab::sha256::sha256_hex;

#[test]
fn issue15_live_assertions_identity_snapshot_gap_fencing_and_static_relay_gap() {
    let report = run_live_assertions_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_syndicate_transport,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert_eq!(report.producers.len(), 2);
    assert_eq!(report.arms.len(), 2);

    let explicit = &report.arms[0];
    let syndicate = &report.arms[1];
    assert_eq!(explicit.arm, CoordinationArm::ExplicitRegistrySubscription);
    assert_eq!(syndicate.arm, CoordinationArm::SyndicateLiveAssertionsModel);

    for arm in &report.arms {
        assert!(arm.events_conserved());
        assert!(arm.first_presence_verified);
        assert!(arm.final_absence_verified);
        // Regression test (#484 finding 1): transitions MUST be strictly chronological!
        assert!(arm.transitions_chronological);
        assert!(arm.transitions.windows(2).all(|w| w[0].tick <= w[1].tick));
        assert!(arm.distinct_provenance_preserved);
        assert!(arm.late_subscriber_snapshot_complete);
        assert!(arm.observer_reconnect_resync_verified);
        assert_eq!(
            arm.snapshot_gap_freshness,
            ObservationFreshness::IncompleteView
        );
        assert_eq!(
            arm.disconnected_freshness,
            ObservationFreshness::UnknownFreshness
        );
        // Regression test: all 3 disappearance causes recorded distinctly
        assert!(arm
            .disappearance_causes_recorded
            .contains_key("explicit_withdrawal"));
        assert!(arm
            .disappearance_causes_recorded
            .contains_key("detected_disconnect"));
        assert!(arm
            .disappearance_causes_recorded
            .contains_key("unknown_remote_liveness"));
        assert!(!arm.predecessor_withdrawal_erased_successor);
        assert_eq!(arm.orphaned_facts_remaining, 0);
        assert_eq!(arm.orphaned_interests_remaining, 0);
        assert_eq!(arm.events_refused, 2); // duplicate handle + out-of-order sequence
        assert_eq!(arm.duplicate_replays_deduplicated, 1);
        assert!(arm.observed_cpu_us.is_unknown_or_unsupported());
        assert!(arm.observed_memory_bytes.is_unknown_or_unsupported());
        assert!(arm.physical_latency_us.is_unknown_or_unsupported());
    }

    // Explicit arm delayed disconnect happens at tick 18 AFTER tick 16 withdrawal,
    // so `final_absence` for `ready:service-alpha` fires at tick 18 (not prematurely at tick 16)!
    let explicit_final = explicit
        .transitions
        .iter()
        .find(|t| t.fact_key == "ready:service-alpha" && t.transition == "final_absence")
        .unwrap();
    assert_eq!(explicit_final.tick, 18);

    // Syndicate facet-scoped cleanup reduces stale window & cleanup delay vs explicit sweep
    assert!(syndicate.nested_facet_children_retracted_automatically);
    assert!(!explicit.nested_facet_children_retracted_automatically);
    assert!(syndicate.stale_eligibility_window_ticks < explicit.stale_eligibility_window_ticks);
    assert!(syndicate.cleanup_delay_ticks < explicit.cleanup_delay_ticks);

    // Real pattern matching check
    assert!(matches_subscription_pattern(
        "ready:service-alpha",
        "ready:*"
    ));
    assert!(!matches_subscription_pattern(
        "heartbeat:producer-b",
        "ready:*"
    ));
    assert!(matches_subscription_pattern("exact:key", "exact:key"));

    // Wire validation against real state: unseen assertion handle on StaleReplay is refused
    let unseen_wire = vec![ProtocolEvent::WireReplayOrInvalid {
        tick: 1,
        kind: WireViolationKind::StaleReplay,
        assertion_id: "never-seen".into(),
        sequence: 99,
    }];
    let unseen_eval =
        simulate_coordination_arm(CoordinationArm::SyndicateLiveAssertionsModel, &unseen_wire)
            .unwrap();
    assert_eq!(unseen_eval.events_refused, 1);
    assert_eq!(unseen_eval.duplicate_replays_deduplicated, 0);

    // Observation disappearance NEVER establishes physical release
    for cause in [
        DisappearanceCause::ExplicitWithdrawal,
        DisappearanceCause::DetectedDisconnect,
        DisappearanceCause::UnknownRemoteLiveness,
    ] {
        assert!(!cause.establishes_physical_release());
    }

    // Snapshot gap MUST yield IncompleteView (never false ConfirmedAbsent!)
    assert_eq!(
        evaluate_snapshot_delta_freshness(10, 12, true, false),
        ObservationFreshness::IncompleteView
    );
    assert_eq!(
        evaluate_snapshot_delta_freshness(10, 11, true, false),
        ObservationFreshness::ConfirmedAbsent
    );
    assert_eq!(
        evaluate_snapshot_delta_freshness(10, 11, false, false),
        ObservationFreshness::UnknownFreshness
    );

    // Direct negative check: empty owner/incarnation=0 rejected
    let bad_id = AssertionIdentity {
        source_owner: "".into(),
        source_incarnation: 0,
        view_generation: 1,
        sequence: 1,
        assertion_id: "a".into(),
        parent_facet_id: None,
        owner_contract_version: "kiln.offer.v1".into(),
        task_id: "t".into(),
        binding_id: "b".into(),
        reservation_id: "r".into(),
        logical_display_name: "name".into(),
    };
    assert!(bad_id.validate().is_err());

    // Direct negative check: duplicate assertion handle in workload is refused
    let mut dup_workload = standard_workload();
    if let ProtocolEvent::Publish { record, .. } = &dup_workload[0] {
        let dup_rec: AssertionRecord = record.clone();
        dup_workload.push(ProtocolEvent::Publish {
            tick: 20,
            record: dup_rec,
        });
    }
    let dup_eval =
        simulate_coordination_arm(CoordinationArm::SyndicateLiveAssertionsModel, &dup_workload)
            .unwrap();
    assert_eq!(dup_eval.events_refused, 3);
    assert!(dup_eval.events_conserved());

    // All 4 stale/identity-weak authority negative controls rejected
    assert_eq!(report.negative_controls.len(), 4);
    assert!(report.negative_controls.iter().all(|c| c.rejected));
    let grant = AuthoritativeGrant {
        reservation_id: "r1".into(),
        task_id: "t1".into(),
        active_owner: "producer-a".into(),
        active_incarnation: 3,
        durable_work_committed: true,
        physical_release_confirmed: false,
    };
    assert!(check_authority_fence(
        &grant,
        "producer-a",
        2,
        ObservationFreshness::ConfirmedPresent,
        StaleAuthorityAction::AuthorizeNewAttemptFromStalePresence
    )
    .is_err());
    assert!(check_authority_fence(
        &grant,
        "producer-a",
        3,
        ObservationFreshness::ConfirmedAbsent,
        StaleAuthorityAction::ReleaseSuccessorAllocationFromPredecessorRetraction
    )
    .is_err());

    // Static RelayEntity::sync gap recorded explicitly
    assert_eq!(report.relay_sync_qualification.symbol, "RelayEntity::sync");
    assert_eq!(
        report.relay_sync_qualification.status,
        "unsupported_static_inspected_gap"
    );
    assert_eq!(
        report.physical_latency_outcome,
        ComparativeOutcome::Unsupported
    );

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue16_causal_backpressure_ledger_conservation_deadlock_probe_and_counterexamples() {
    let report = run_causal_backpressure_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_syndicate_broker,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert_eq!(report.scenario_runs.len(), 12); // 6 scenarios x 2 arms
    assert!(report.cyclic_feedback_deadlock_exposed);
    assert_eq!(
        report.quiet_source_protection_outcome,
        ComparativeOutcome::Improvement
    );
    assert!(matches!(
        report.no_fanout_control_outcome,
        ComparativeOutcome::NoImprovement | ComparativeOutcome::Regression
    ));
    assert_eq!(
        report.physical_latency_outcome,
        ComparativeOutcome::Unsupported
    );

    for run in &report.scenario_runs {
        assert!(run.events_conserved());
        assert!(run.accounting_check.valid);
        assert!(run.lifecycle_trace.conservation_verified);
        assert_eq!(run.cap_overshoot_events, 0);
        assert_eq!(run.cap_overshoot_bytes, 0);
        // Regression test (#484 finding 2): raw ledger_events retained in JSON and matches admitted events!
        assert!(!run.ledger_events.is_empty());
        let json = run.to_json();
        assert_eq!(
            json.get("ledger_events").unwrap().as_array().unwrap().len(),
            run.ledger_events.len()
        );
        let issued_count = run.ledger_events.iter().filter(|e| e.op.is_issue()).count();
        assert_eq!(issued_count + run.rejected_events, run.offered_events);
        assert!(run
            .physical_throughput_events_per_sec
            .is_unknown_or_unsupported());
        assert!(run.physical_memory_bytes.is_unknown_or_unsupported());
    }

    // Regression test (#484 finding 2): tightening caps ACTUALLY alters simulated rejections!
    let tight_caps = AggregateCaps {
        max_aggregate_events: 1,
        max_aggregate_bytes: 512,
        max_concurrency: 1,
        max_retries: 1,
        horizon_ticks: 40,
        per_source_credit_limit: 1,
        per_source_byte_limit: 512,
    };
    let loose_run = simulate_backpressure_scenario(
        "expansion_burst_and_deep_fan_out",
        BackpressureArm::LocalQueueFlowControl,
        &report.matched_caps,
    )
    .unwrap();
    let tight_run = simulate_backpressure_scenario(
        "expansion_burst_and_deep_fan_out",
        BackpressureArm::LocalQueueFlowControl,
        &tight_caps,
    )
    .unwrap();
    assert!(tight_run.rejected_events > loose_run.rejected_events);
    assert!(tight_run.events_conserved());

    // Noisy-beside-quiet: causal credits protect quiet source wait ticks
    let local_nq = report
        .scenario_runs
        .iter()
        .find(|s| {
            s.scenario_id == "noisy_beside_quiet_source"
                && s.arm == BackpressureArm::LocalQueueFlowControl
        })
        .unwrap();
    let causal_nq = report
        .scenario_runs
        .iter()
        .find(|s| {
            s.scenario_id == "noisy_beside_quiet_source"
                && s.arm == BackpressureArm::CausalSourceCreditBackpressure
        })
        .unwrap();
    assert!(causal_nq.quiet_source_wait_ticks < local_nq.quiet_source_wait_ticks);
    assert!(causal_nq.noisy_source_throttled_ticks > 0);

    // Cancellation scenario exercises late delivery & retains external reconciliation obligation
    let cancel_causal = report
        .scenario_runs
        .iter()
        .find(|s| {
            s.scenario_id == "cancellation_queued_descendants_and_failed_branches"
                && s.arm == BackpressureArm::CausalSourceCreditBackpressure
        })
        .unwrap();
    assert_eq!(cancel_causal.late_deliveries_observed, 1);
    assert_eq!(
        cancel_causal.accounting_check.per_source[0].external_reconciliations_pending,
        1
    );

    // Coalesced shared work linked without multiplying physical cost
    let burst_causal = report
        .scenario_runs
        .iter()
        .find(|s| {
            s.scenario_id == "expansion_burst_and_deep_fan_out"
                && s.arm == BackpressureArm::CausalSourceCreditBackpressure
        })
        .unwrap();
    assert_eq!(
        burst_causal.accounting_check.per_source[0].coalesced_dependents_not_multiplied,
        1
    );

    // All 4 minimal accounting-bug counterexamples caught by verify_credit_ledger
    assert_eq!(report.counterexamples.len(), 4);
    assert!(report.counterexamples.iter().all(|c| c.detected_by_checker));

    // Regression test (#484 finding 2): unknown parent_event_id MUST be rejected by verify_credit_ledger!
    let unknown_parent = vec![CreditLedgerEvent {
        tick: 1,
        event_id: "orphan-child".into(),
        parent_event_id: Some("never-issued-parent".into()),
        initiating_source: "s1".into(),
        op: LedgerOpKind::IssueChildFanout,
        work_item_credits: 1,
        payload_bytes: 128,
        external_effect_reconciliation_pending: false,
    }];
    let up_res = verify_credit_ledger(&unknown_parent, false);
    assert!(!up_res.valid);
    assert_eq!(
        up_res.violation_kind.as_deref(),
        Some("unknown_parent_event")
    );

    // Direct negative check: coalesced dependent billing non-zero credits MUST fail ledger check
    let bad_coalesced = vec![CreditLedgerEvent {
        tick: 1,
        event_id: "c1".into(),
        parent_event_id: None,
        initiating_source: "s1".into(),
        op: LedgerOpKind::CoalescedDependentLinkedNoExtraCost,
        work_item_credits: 1,
        payload_bytes: 0,
        external_effect_reconciliation_pending: false,
    }];
    assert!(!verify_credit_ledger(&bad_coalesced, false).valid);

    // Direct negative check: invalid zero cap rejected
    let bad_caps = AggregateCaps {
        max_aggregate_events: 0,
        max_aggregate_bytes: 1024,
        max_concurrency: 1,
        max_retries: 1,
        horizon_ticks: 10,
        per_source_credit_limit: 2,
        per_source_byte_limit: 512,
    };
    assert!(bad_caps.validate().is_err());

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue17_cgroup_isolation_budget_parent_survival_oom_join_and_hints() {
    let report = run_cgroup_isolation_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_linux_cgroup_v2_host,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.exit_137_non_oom_negative_control_passed);
    assert!(report.exit_137_unknown_mem_events_control_passed);
    assert!(report.enrollment_failure_passthrough_rejected);
    assert!(report.optional_ebpf_arm_status.contains("unsupported"));

    // Matched aggregate budget: parent headroom + child <= aggregate AND checked_add rejects overflow!
    report.matched_budget.validate().unwrap();
    let mut bad_budget = report.matched_budget.clone();
    bad_budget.parent_reserved_memory_mib = 1024;
    bad_budget.tool_child_memory_max_mib = 1536;
    assert!(bad_budget.validate().is_err());
    let mut overflow_budget = report.matched_budget.clone();
    overflow_budget.parent_reserved_memory_mib = u64::MAX;
    overflow_budget.tool_child_memory_max_mib = 1;
    assert!(overflow_budget.validate().is_err());

    // Arm summaries conserve planned tasks and derive CPU vs memory outcomes from case results
    assert_eq!(report.arm_summaries.len(), 2);
    for s in &report.arm_summaries {
        assert!(s.conserved());
    }
    let session = report
        .arm_summaries
        .iter()
        .find(|s| s.arm == CgroupArm::SessionOnlyCgroup)
        .unwrap();
    let per_tool = report
        .arm_summaries
        .iter()
        .find(|s| s.arm == CgroupArm::SessionParentPlusPerToolChildCgroups)
        .unwrap();
    assert_eq!(session.parent_lost_or_restarted_count, 1);
    assert_eq!(per_tool.parent_lost_or_restarted_count, 0);
    assert_eq!(
        per_tool.memory_comparison_outcome,
        ComparativeOutcome::Improvement
    );
    assert_eq!(
        per_tool.cpu_comparison_outcome,
        ComparativeOutcome::Regression
    );

    // Regression tests (#484 finding 3):
    // 1. Exit 137 with missing (`None`) memory.events MUST return SigkillUnknownMemoryEvents (NEVER coerce None to 0!)
    assert_eq!(
        classify_termination_cause(Some(137), Some(9), None, None, 0, true, true),
        TerminationCause::SigkillUnknownMemoryEvents
    );
    // 2. Exit 137 with explicit Some(0), Some(0) returns SigkillWithoutCgroupOom
    assert_eq!(
        classify_termination_cause(Some(137), Some(9), Some(0), Some(0), 0, true, true),
        TerminationCause::SigkillWithoutCgroupOom
    );
    // 3. Non-zero exit code (e.g. Some(1)) MUST return NonZeroExitNonOom (NEVER NormalExit!)
    assert_eq!(
        classify_termination_cause(Some(1), None, Some(0), Some(0), 0, true, true),
        TerminationCause::NonZeroExitNonOom
    );
    // 4. Failed enrollment MUST abort; unverified orphan cleanup MUST preserve unknown cleanup
    assert_eq!(
        classify_termination_cause(Some(0), None, Some(0), Some(0), 0, false, true),
        TerminationCause::EnrollmentFailedAborted
    );
    assert_eq!(
        classify_termination_cause(Some(143), Some(15), Some(0), Some(0), 0, true, false),
        TerminationCause::CancelledWithUnknownOrphanCleanup
    );

    // 5. Pure parent-state oracle exercises all 4 ParentStateOutcome variants!
    assert_eq!(
        classify_parent_state(10, 11, true, false, false),
        ParentStateOutcome::SurvivedIntact
    );
    assert_eq!(
        classify_parent_state(10, 10, false, false, true),
        ParentStateOutcome::ReconstructedFromCheckpoint
    );
    assert_eq!(
        classify_parent_state(10, 1, false, true, false),
        ParentStateOutcome::RestartedClean
    );
    assert_eq!(
        classify_parent_state(10, 0, false, false, false),
        ParentStateOutcome::StateLost
    );

    // Hints NEVER enlarge aggregate budget and token proxy is rejected
    assert_eq!(report.hint_decisions.len(), 5);
    assert!(report
        .hint_decisions
        .iter()
        .all(|h| !h.enlarged_aggregate_budget));
    let inflated = evaluate_resource_hint(
        &ResourceHintProposal {
            hint_case_id: "huge".into(),
            proposed_memory_mib: Some(999_999),
            proposed_cpu_millicores: Some(999_999),
            uses_model_token_proxy: false,
        },
        &report.matched_budget,
    );
    assert_eq!(
        inflated.admitted_memory_mib,
        report.matched_budget.tool_child_memory_max_mib
    );

    for c in &report.cases {
        assert!(c.lifecycle_trace.conservation_verified);
        assert!(c.peak_memory_mib.is_unknown_or_unsupported());
        assert!(c.physical_psi_some_us.is_unknown_or_unsupported());
    }

    let custom = MatchedAggregateCgroupBudget {
        aggregate_cpu_quota_millicores: 1000,
        aggregate_memory_max_mib: 1024,
        aggregate_swap_max_mib: 0,
        aggregate_pids_max: 16,
        queue_limit: 2,
        wall_time_limit_ticks: 20,
        max_retries: 1,
        parent_reserved_memory_mib: 256,
        parent_reserved_cpu_millicores: 250,
        tool_child_memory_max_mib: 768,
        tool_child_cpu_quota_millicores: 750,
    };
    assert!(custom.validate().is_ok());

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue18_ebpf_bundles_aspen_gap_layout_boundaries_and_negative_controls() {
    let report = run_ebpf_bundles_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_kernel_bpf_runtime,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert_eq!(
        report.physical_overhead_outcome,
        ComparativeOutcome::Unsupported
    );
    assert!(report.missing_evidence_zero_event_rejected);

    // Aspen/Molten prerequisite stays explicitly blocked
    assert!(!report.aspen_prerequisite_gap.bpf_effect_contract_admitted);
    assert_eq!(report.aspen_prerequisite_gap.wit_imports_declared, 0);
    assert_eq!(
        report.aspen_prerequisite_gap.execution_profile_status,
        BundleExecutionOutcome::BlockedMissingOwnerContract
    );
    assert!(
        report
            .aspen_prerequisite_gap
            .iroh_digest_verified_separate_from_execution_auth
    );

    // Both native & Wasm arms share exact same BPF digest, attach target, and oracle events
    assert_eq!(report.controller_arms.len(), 2);
    assert_eq!(
        report.controller_arms[0].profile,
        ControllerProfile::NativeLibbpfController
    );
    assert_eq!(
        report.controller_arms[1].profile,
        ControllerProfile::PinnedWasmController
    );
    assert_eq!(
        report.controller_arms[0].bpf_sha256,
        report.controller_arms[1].bpf_sha256
    );
    for arm in &report.controller_arms {
        assert!(arm.oracle_reconciled());
        assert!(!arm.missing_evidence_treated_as_zero_success);
        assert!(arm.controller_cpu_us.is_unknown_or_unsupported());
        assert!(arm.controller_memory_bytes.is_unknown_or_unsupported());
        assert!(arm.workload_perturbation_ns.is_unknown_or_unsupported());
    }

    // Missing evidence (expected > 0, observed == 0) MUST fail oracle_reconciled()
    let mut missing = report.controller_arms[0].clone();
    missing.observed_events = 0;
    assert!(!missing.oracle_reconciled());

    // Compatibility matrix rejects missing BTF/ringbuf
    let no_btf = KernelFeatureMatrixCell::evaluate(
        "no-btf", "x86_64", "6.12", false, true, true, true, true, true,
    );
    assert_eq!(no_btf.verdict, BundleExecutionOutcome::UnsupportedFeature);

    // Schema layout checks verify decoded field values too!
    assert_eq!(report.schema_layout_checks.len(), 6);
    assert!(report.schema_layout_checks[0..3]
        .iter()
        .all(|c| c.valid && c.decoded_event.is_some() && !c.unsafe_raw_cast_permitted));
    assert!(report.schema_layout_checks[3..6]
        .iter()
        .all(|c| !c.valid && !c.unsafe_raw_cast_permitted));
    let mut wrong_val_bytes = [0u8; 24];
    wrong_val_bytes[0..8].copy_from_slice(&999u64.to_le_bytes());
    let bad_val = validate_event_wire_layout(
        "wrong-val",
        LayoutBoundaryKind::KernelBtfLayout,
        &wrong_val_bytes,
        true,
        [0, 8, 12, 16],
        Some(DecodedProbeEvent {
            ts_seq: 1001,
            pid: 42,
            tid: 43,
            tag: 1,
        }),
    );
    assert!(!bad_val.valid);

    // Regression tests (#484 finding 4):
    // 1. `!detach_verified` with `guest_trapped == false` MUST return UnknownCleanup (NEVER CompleteReconciled!)
    let base_req = BundleAdmissionRequest {
        candidate_bpf_sha256: &report.authority_manifest.admitted_bpf_sha256,
        requested_target: &report.authority_manifest.admitted_attach_target,
        requested_map: "events_ringbuf_readonly",
        probe_is_read_only: true,
        kernel_verifier_passed: true,
        wasm_sandbox_active: true,
        requests_unadmitted_privileged_host_import: false,
        emitted_events: 10,
        emitted_bytes: 240,
        elapsed_ticks: 10,
        guest_trapped: false,
        detach_verified: true,
    };
    let (undetached, _) = evaluate_bundle_admission(
        &report.authority_manifest,
        &BundleAdmissionRequest {
            detach_verified: false,
            ..base_req.clone()
        },
    );
    assert_eq!(undetached, BundleExecutionOutcome::UnknownCleanup);

    // 2. Disallowed map, mutating probe, byte overflow, and duration overflow ALL enforced!
    let (bad_map, _) = evaluate_bundle_admission(
        &report.authority_manifest,
        &BundleAdmissionRequest {
            requested_map: "unadmitted_write_map",
            ..base_req.clone()
        },
    );
    assert_eq!(bad_map, BundleExecutionOutcome::DeniedBeforeAttach);
    let (mut_probe, _) = evaluate_bundle_admission(
        &report.authority_manifest,
        &BundleAdmissionRequest {
            probe_is_read_only: false,
            ..base_req.clone()
        },
    );
    assert_eq!(mut_probe, BundleExecutionOutcome::DeniedBeforeAttach);
    let (byte_over, _) = evaluate_bundle_admission(
        &report.authority_manifest,
        &BundleAdmissionRequest {
            emitted_bytes: report.authority_manifest.max_event_bytes + 1,
            ..base_req.clone()
        },
    );
    assert_eq!(
        byte_over,
        BundleExecutionOutcome::DetachedCleanlyBoundedOverflow
    );
    let (dur_over, _) = evaluate_bundle_admission(
        &report.authority_manifest,
        &BundleAdmissionRequest {
            elapsed_ticks: report.authority_manifest.max_duration_ticks + 1,
            ..base_req
        },
    );
    assert_eq!(dur_over, BundleExecutionOutcome::PartialEffectsDetached);

    assert_eq!(report.negative_controls.len(), 6);
    assert_eq!(report.component_licenses.len(), 3);
    assert!(report
        .component_licenses
        .iter()
        .all(|l| l.inspected_separately_from_repo));

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue19_probe_overhead_usdt_disabled_tokio_dtrace_order_and_failure_bounds() {
    let report = run_probe_overhead_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_native_probe_runtime,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert_eq!(
        report.physical_speedup_outcome,
        ComparativeOutcome::Unsupported
    );
    assert!(!report.arm64_target_cell_qualified);

    // Regression test (#484 finding 5): 6 arms including distinct LD_PRELOAD vs RuntimeInjection,
    // and UntracedControl reports None (null) for per_thread_attribution_ok / nested_calls_preserved!
    assert_eq!(report.arm_evaluations.len(), 6);
    let untraced = report
        .arm_evaluations
        .iter()
        .find(|a| a.arm == ProbeArmKind::UntracedControl)
        .unwrap();
    assert_eq!(untraced.per_thread_attribution_ok, None);
    assert_eq!(untraced.nested_calls_preserved, None);

    let oracle = report
        .arm_evaluations
        .iter()
        .find(|a| a.arm == ProbeArmKind::ApplicationOracleBaseline)
        .unwrap();
    assert!(oracle.oracle_perturbation_ticks > 0);

    let preload = report
        .arm_evaluations
        .iter()
        .find(|a| a.arm == ProbeArmKind::BpftimeUserspaceUprobePreload)
        .unwrap();
    let inject = report
        .arm_evaluations
        .iter()
        .find(|a| a.arm == ProbeArmKind::BpftimeUserspaceUprobeRuntimeInjection)
        .unwrap();
    assert_eq!(preload.attach_mode, AttachMode::UserspaceLdPreload);
    assert_eq!(inject.attach_mode, AttachMode::UserspaceRuntimeInjection);
    assert_eq!(inject.status, ProbeObservationStatus::IncompleteAttachGap);

    for arm in &report.arm_evaluations {
        assert!(arm.lifecycle_trace.conservation_verified);
        assert!(arm.physical_latency_ns.is_unknown_or_unsupported());
        assert!(arm.observer_cpu_us.is_unknown_or_unsupported());
        assert!(arm.observer_memory_bytes.is_unknown_or_unsupported());
    }

    // Regression test (#484 finding 5): USDT control runs all 3 paths independently
    let ctrl = run_usdt_disabled_negative_control(32);
    assert_eq!(ctrl.disabled_closures_evaluated, 0);
    assert_eq!(ctrl.enabled_closures_evaluated, 32);
    assert_eq!(
        ctrl.fixture_output_digest_untraced,
        ctrl.fixture_output_digest_probe_disabled
    );
    assert_eq!(
        ctrl.fixture_output_digest_untraced,
        ctrl.fixture_output_digest_probe_enabled
    );
    assert!(ctrl.side_effect_free_verified);

    // Tokio-dtrace reconciliation
    let td = &report.tokio_dtrace_reconciliation;
    assert!(td.reconciled_ok);
    assert_eq!(td.terminate_before_poll_end_pairs_reconciled, 1);
    assert_eq!(td.terminate_without_poll_end_accepted, 1);
    assert_eq!(td.false_unmatched_polls, 0);
    assert_eq!(td.incomplete_poll_intervals, 0);
    assert!(!td.complete_causal_wakeup_trace_claimed);

    // Regression test (#484 finding 5):
    // 1. Unclosed poll-start MUST make reconciled_ok == false!
    let open_stream = vec![TokioDtraceEvent {
        seq: 1,
        tick: 1,
        run_id: "r".into(),
        process_id: 1,
        task_id: Some(9),
        worker_thread_id: 1,
        kind: TokioDtraceEventKind::TaskPollStart,
    }];
    let open_rec = reconcile_tokio_dtrace_stream(&open_stream);
    assert_eq!(open_rec.incomplete_poll_intervals, 1);
    assert!(!open_rec.reconciled_ok);

    // 2. Back-to-back TaskPollStart on same active task MUST count overwritten incomplete interval!
    let double_start = vec![
        TokioDtraceEvent {
            seq: 1,
            tick: 1,
            run_id: "r".into(),
            process_id: 1,
            task_id: Some(9),
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::TaskPollStart,
        },
        TokioDtraceEvent {
            seq: 2,
            tick: 2,
            run_id: "r".into(),
            process_id: 1,
            task_id: Some(9),
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::TaskPollStart,
        },
        TokioDtraceEvent {
            seq: 3,
            tick: 3,
            run_id: "r".into(),
            process_id: 1,
            task_id: Some(9),
            worker_thread_id: 1,
            kind: TokioDtraceEventKind::TaskPollEnd,
        },
    ];
    let ds_rec = reconcile_tokio_dtrace_stream(&double_start);
    assert_eq!(ds_rec.incomplete_poll_intervals, 1);
    assert!(!ds_rec.reconciled_ok);

    // 3. Orphan TaskPollEnd caught
    let bad_stream = vec![TokioDtraceEvent {
        seq: 1,
        tick: 1,
        run_id: "r".into(),
        process_id: 1,
        task_id: Some(9),
        worker_thread_id: 1,
        kind: TokioDtraceEventKind::TaskPollEnd,
    }];
    let bad_rec = reconcile_tokio_dtrace_stream(&bad_stream);
    assert!(!bad_rec.reconciled_ok);
    assert_eq!(bad_rec.false_unmatched_polls, 1);

    assert_eq!(report.failure_and_unsupported_cases.len(), 5);
    assert!(report.failure_and_unsupported_cases.iter().all(|f| {
        !f.silent_privilege_escalation_occurred && !f.complete_observation_claim_permitted
    }));

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue20_postmortem_tokio_oracle_torn_state_idle_worker_and_refusals() {
    let report = run_postmortem_tokio_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_hansei_linux_core_runtime,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.seed_toolchain_preserved);
    assert!(!report.throughput_benefit_presumed);
    assert_eq!(report.hansei_license, "MPL-2.0");
    assert_eq!(
        report.diagnostic_accuracy_contract_outcome,
        ComparativeOutcome::Improvement
    );

    assert_eq!(report.fixture_comparisons.len(), 12);
    for fc in &report.fixture_comparisons {
        assert!(fc.tasks_accounted());
        assert!(fc.retained_core_bytes.is_unknown_or_unsupported());
        assert!(fc.physical_analysis_ms.is_unknown_or_unsupported());
    }

    // Regression test (#484 finding 6): inconsistent discovered_tasks MUST fail tasks_accounted()!
    let mut bad_disc = report.fixture_comparisons[0].clone();
    bad_disc.discovered_tasks = 99;
    assert!(!bad_disc.tasks_accounted());

    // Regression test (#484 finding 6): empty provenance strings (`"" == ""`) MUST be refused!
    let mut empty_prov = report.capture_provenance.clone();
    empty_prov.expected_executable_sha256 = String::new();
    empty_prov.observed_executable_sha256 = String::new();
    let (empty_st, _) = validate_core_capture(&empty_prov);
    assert_eq!(
        empty_st,
        CaptureValidationStatus::RefusedBinaryDebugMismatch
    );

    // Benign parked idle worker: Hansei has 0 false deadlocks while naive logs have 1
    let hansei_idle = report
        .fixture_comparisons
        .iter()
        .find(|f| {
            f.oracle_expected_state == ExpectedTaskState::BenignParkedIdleWorker
                && f.tool_arm == DiagnosticToolArm::HanseiPostmortemCensusAndTrace
        })
        .unwrap();
    assert_eq!(hansei_idle.false_deadlock_labels, 0);

    // Mid-poll torn task state kept distinct
    let hansei_torn = report
        .fixture_comparisons
        .iter()
        .find(|f| {
            f.oracle_expected_state == ExpectedTaskState::MidPollPossiblyTorn
                && f.tool_arm == DiagnosticToolArm::HanseiPostmortemCensusAndTrace
        })
        .unwrap();
    assert_eq!(hansei_torn.possibly_torn_tasks, 1);

    assert_eq!(report.negative_controls.len(), 5);
    assert!(report
        .negative_controls
        .iter()
        .all(|n| n.refused_empty_success));

    let mut bad_tinfo = report.capture_provenance.clone();
    bad_tinfo.tinfo_or_dwarf_sha256 = sha256_hex(b"rebuilt-tinfo");
    let (st, _) = validate_core_capture(&bad_tinfo);
    assert_eq!(st, CaptureValidationStatus::RefusedBinaryDebugMismatch);

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}

#[test]
fn issue21_hubris_supervision_cohort_stages_faults_and_negative_controls() {
    let report = run_hubris_supervision_suite().unwrap();
    assert_eq!(report.evidence_class, EvidenceClass::BoundedContractHarness);
    assert_eq!(
        report.external_emulator_runtime,
        EvidenceClass::UnavailableExternalRuntime
    );
    assert!(report.tests_conserved());
    assert!(!report.cohort.upstream_evidence_heads_assumed_compatible);
    assert_eq!(
        report.cohort.sp_test_osfc26_policy,
        "design_reference_only_do_not_pin"
    );
    // Regression test (#484 finding 7): separate contract_fixture_status from unavailable external emulator!
    assert_eq!(
        report.contract_fixture_status,
        QualificationStageStatus::PassedContractFixture
    );
    assert_eq!(
        report.compilation_and_boot_status,
        QualificationStageStatus::UnavailableExternalEmulator
    );
    assert_eq!(
        report.emulator_test_execution_status,
        QualificationStageStatus::UnavailableExternalEmulator
    );
    assert_eq!(
        report.physical_hardware_qualification_status,
        QualificationStageStatus::UnavailablePhysicalHardware
    );
    assert_eq!(
        report.contract_supervision_outcome,
        ComparativeOutcome::Inconclusive
    );
    assert!(report.silicon_timing_ns.is_unknown_or_unsupported());
    assert!(!report.real_mpu_coverage_established);

    let fault_case = report
        .cases
        .iter()
        .find(|c| c.case_id == "authored_server_fault_and_supervisor_restart")
        .unwrap();
    assert_eq!(
        fault_case.trigger,
        RestartTriggerKind::FaultTriggeredRestart
    );
    assert_eq!(fault_case.generation_before, 0);
    assert_eq!(fault_case.generation_after, 1);
    assert!(fault_case.blocked_peer_received_dead_code);
    assert!(fault_case.unaffected_peer_state_intact);
    assert_eq!(
        fault_case.post_restart_ipc_outcome,
        Some(IpcCheckOutcome::Succeeded)
    );

    // Skipped peripheral case reports None (null) for post_restart_ipc_outcome!
    let skipped_case = report
        .cases
        .iter()
        .find(|c| c.case_id == "unsupported_silicon_i2c_pmbus_peripheral_reduced")
        .unwrap();
    assert_eq!(
        skipped_case.test_status,
        FirmwareTestStatus::SkippedUnsupportedPeripheral
    );
    assert_eq!(skipped_case.post_restart_ipc_outcome, None);

    let timeout_case = report
        .cases
        .iter()
        .find(|c| c.case_id == "bounded_test_timeout_never_passes")
        .unwrap();
    assert_eq!(timeout_case.test_status, FirmwareTestStatus::TimedOutFailed);
    assert_eq!(timeout_case.post_restart_ipc_outcome, None);

    for c in &report.cases {
        assert!(!c.demo_wide_process_matching_used);
        assert!(!c.hardware_flashing_or_key_mutation);
        assert!(c.fresh_artifact_dir_used);
        assert!(c.owned_subprocess_cleanup_verified);
    }

    assert_eq!(report.negative_controls.len(), 5);
    assert!(report
        .negative_controls
        .iter()
        .all(|n| n.detected_by_checker));

    // Regression tests (#484 finding 7):
    // 1. usize::MAX + 1 overflow in lease check MUST be rejected (not saturate!)
    assert_eq!(
        check_hubris_ipc_call(1, 1, usize::MAX, usize::MAX, 1, false),
        IpcCheckOutcome::InvalidLeaseRejected
    );
    assert_eq!(
        check_hubris_ipc_call(1, 2, 64, 0, 16, false),
        IpcCheckOutcome::DeadCodeStaleGenerationRejected
    );
    assert_eq!(
        check_hubris_ipc_call(2, 2, 64, 0, 16, true),
        IpcCheckOutcome::InvalidLeaseRejected
    );
    // 2. Empty digests (`"" == ""`) MUST be refused in validate_humility_hif_dump!
    let (empty_st, _) = validate_humility_hif_dump("", "", true, 1, 32);
    assert_eq!(empty_st, DebugDumpValidation::ArchiveMismatchRefused);
    let (hif_st, _) = validate_humility_hif_dump("abc", "abc", true, 100, 32);
    assert_eq!(hif_st, DebugDumpValidation::HifBudgetExceededRefused);

    parse_json(&report.to_json().to_pretty_string()).unwrap();
}
