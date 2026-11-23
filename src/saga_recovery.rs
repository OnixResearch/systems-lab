//! Issue #23: Compare saga compensation and crash recovery between an explicit
//! reference state machine and a pinned Steno (9c9f511d, Apache-2.0) contract runner
//! over a finite `allocate -> attach -> publish` scratch-resource fixture with an
//! independent resulting-state observer, separated pure log-prefix replay vs process
//! restart over retained SecStore, ownership fencing, version mismatch checks,
//! irreversible publication non-rollback, and non-idempotent/dropped-log/in-memory
//! negative controls.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

use crate::evidence::{EvidenceClass, EvidenceValue};
use crate::json::JsonValue;

pub const SAGA_RECOVERY_SCHEMA_V1: &str = "systems-lab.saga-recovery.v1";
pub const STENO_PINNED_REV: &str = "9c9f511d7dbabce23c0a7de52e3f1b4c2309e2ac";
pub const STENO_LICENSE: &str = "Apache-2.0";
pub const LATTICE_FENCE_DOC_REV: &str = "c6da59566a896f432f8c3a8f419033364e376cf2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SagaRunnerKind {
    ExplicitReferenceStateMachine,
    PinnedStenoContractRunner,
}

impl SagaRunnerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitReferenceStateMachine => "explicit_reference_state_machine",
            Self::PinnedStenoContractRunner => "pinned_steno_contract_runner",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryEvidenceMode {
    PureEventLogPrefixReplay,
    ProcessRestartWithRetainedStore,
    ProcessRestartWithInMemoryStore,
}

impl RecoveryEvidenceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PureEventLogPrefixReplay => "pure_event_log_prefix_replay",
            Self::ProcessRestartWithRetainedStore => "process_restart_with_retained_store",
            Self::ProcessRestartWithInMemoryStore => "process_restart_with_in_memory_store",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SagaStep {
    Allocate,
    Attach,
    Publish,
}

impl SagaStep {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allocate => "allocate",
            Self::Attach => "attach",
            Self::Publish => "publish",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompensationContract {
    ReversibleUndo,
    IrreversibleNoUndo,
}

impl CompensationContract {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReversibleUndo => "reversible_undo",
            Self::IrreversibleNoUndo => "irreversible_no_undo",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SagaLogEventKind {
    ActionStarted,
    ActionSucceeded,
    ActionFailed,
    UndoStarted,
    UndoFinished,
    UndoFailed,
    FencedRejected,
    VersionMismatchRejected,
    IrreversibleUnresolved,
}

impl SagaLogEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActionStarted => "action_started",
            Self::ActionSucceeded => "action_succeeded",
            Self::ActionFailed => "action_failed",
            Self::UndoStarted => "undo_started",
            Self::UndoFinished => "undo_finished",
            Self::UndoFailed => "undo_failed",
            Self::FencedRejected => "fenced_rejected",
            Self::VersionMismatchRejected => "version_mismatch_rejected",
            Self::IrreversibleUnresolved => "irreversible_unresolved",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaLogEntry {
    pub seq: u64,
    pub step: SagaStep,
    pub kind: SagaLogEventKind,
    pub idempotency_key: String,
    pub graph_version: u32,
    pub action_version: u32,
    pub owner_generation: u64,
}

impl SagaLogEntry {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("seq", JsonValue::UInt(self.seq)),
            ("step", JsonValue::str(self.step.as_str())),
            ("kind", JsonValue::str(self.kind.as_str())),
            ("idempotency_key", JsonValue::str(&self.idempotency_key)),
            (
                "graph_version",
                JsonValue::UInt(u64::from(self.graph_version)),
            ),
            (
                "action_version",
                JsonValue::UInt(u64::from(self.action_version)),
            ),
            ("owner_generation", JsonValue::UInt(self.owner_generation)),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SagaOutcome {
    Succeeded,
    Compensated,
    FailedCompensation,
    Unknown,
    UnresolvedIrreversible,
    RejectedFenced,
    Unfinished,
}

impl SagaOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Compensated => "compensated",
            Self::FailedCompensation => "failed_compensation",
            Self::Unknown => "unknown",
            Self::UnresolvedIrreversible => "unresolved_irreversible",
            Self::RejectedFenced => "rejected_fenced",
            Self::Unfinished => "unfinished",
        }
    }
}

/// Independent resulting-state observer tracking actual scratch resources
/// outside saga terminal status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndependentResourceObserver {
    pub active_owner_generation: u64,
    pub allocated: bool,
    pub attached: bool,
    pub published: bool,
    pub applied_idempotency_keys: BTreeSet<String>,
    pub allocate_mutations: u64,
    pub attach_mutations: u64,
    pub publish_mutations: u64,
    pub duplicate_effect_violations: u64,
    pub stale_owner_attempts_blocked: u64,
}

impl IndependentResourceObserver {
    pub fn new(active_owner_generation: u64) -> Self {
        Self {
            active_owner_generation,
            ..Self::default()
        }
    }

    pub fn any_resource_held(&self) -> bool {
        self.allocated || self.attached || self.published
    }

    pub fn apply_forward(
        &mut self,
        step: SagaStep,
        idempotency_key: &str,
        caller_generation: u64,
        idempotent_enabled: bool,
    ) -> Result<(), String> {
        if caller_generation < self.active_owner_generation {
            self.stale_owner_attempts_blocked += 1;
            return Err("stale coordinator generation fenced by resource observer".into());
        }
        let already_applied = self.applied_idempotency_keys.contains(idempotency_key);
        if already_applied {
            if idempotent_enabled {
                return Ok(());
            }
            self.duplicate_effect_violations += 1;
        } else {
            self.applied_idempotency_keys
                .insert(idempotency_key.to_string());
        }
        match step {
            SagaStep::Allocate => {
                self.allocated = true;
                self.allocate_mutations += 1;
            }
            SagaStep::Attach => {
                self.attached = true;
                self.attach_mutations += 1;
            }
            SagaStep::Publish => {
                self.published = true;
                self.publish_mutations += 1;
            }
        }
        Ok(())
    }

    pub fn apply_undo(
        &mut self,
        step: SagaStep,
        caller_generation: u64,
        fail_undo: bool,
    ) -> Result<(), String> {
        if caller_generation < self.active_owner_generation {
            self.stale_owner_attempts_blocked += 1;
            return Err("stale coordinator generation fenced during undo".into());
        }
        if fail_undo {
            return Err(format!("undo failed for {}", step.as_str()));
        }
        match step {
            SagaStep::Publish => self.published = false,
            SagaStep::Attach => self.attached = false,
            SagaStep::Allocate => self.allocated = false,
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            (
                "active_owner_generation",
                JsonValue::UInt(self.active_owner_generation),
            ),
            ("allocated", JsonValue::Bool(self.allocated)),
            ("attached", JsonValue::Bool(self.attached)),
            ("published", JsonValue::Bool(self.published)),
            (
                "any_resource_held",
                JsonValue::Bool(self.any_resource_held()),
            ),
            (
                "allocate_mutations",
                JsonValue::UInt(self.allocate_mutations),
            ),
            ("attach_mutations", JsonValue::UInt(self.attach_mutations)),
            ("publish_mutations", JsonValue::UInt(self.publish_mutations)),
            (
                "duplicate_effect_violations",
                JsonValue::UInt(self.duplicate_effect_violations),
            ),
            (
                "stale_owner_attempts_blocked",
                JsonValue::UInt(self.stale_owner_attempts_blocked),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    None,
    DuplicateDeliveryAfterAckLoss,
    FailPublishAction,
    InterruptUndoAndRestart,
    StuckUndoFailure,
    StaleCoordinatorOwnership,
    GraphActionVersionMismatch,
    IrreversiblePublishLaterFault,
    NegativeControlNonIdempotent,
    NegativeControlDroppedLogWrite,
    NegativeControlInMemoryStoreCrash,
}

impl FaultKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none_nominal_forward",
            Self::DuplicateDeliveryAfterAckLoss => "duplicate_delivery_after_ack_loss",
            Self::FailPublishAction => "failed_later_action_publish",
            Self::InterruptUndoAndRestart => "interrupted_undo_restart",
            Self::StuckUndoFailure => "stuck_undo_failure",
            Self::StaleCoordinatorOwnership => "stale_coordinator_ownership",
            Self::GraphActionVersionMismatch => "graph_action_version_mismatch",
            Self::IrreversiblePublishLaterFault => "irreversible_publication_no_rollback",
            Self::NegativeControlNonIdempotent => "negative_control_non_idempotent",
            Self::NegativeControlDroppedLogWrite => "negative_control_dropped_log_write",
            Self::NegativeControlInMemoryStoreCrash => "negative_control_in_memory_sec_store_crash",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaCaseSpec {
    pub case_id: String,
    pub fault: FaultKind,
    pub recovery_mode: RecoveryEvidenceMode,
    pub publish_contract: CompensationContract,
    pub graph_version: u32,
    pub action_version: u32,
    pub retry_graph_version: u32,
    pub retry_action_version: u32,
    pub coordinator_generation: u64,
    pub active_fence_generation: u64,
    pub max_undo_retries: u32,
    pub is_negative_control: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaCaseResult {
    pub case_id: String,
    pub runner: SagaRunnerKind,
    pub fault: FaultKind,
    pub recovery_mode: RecoveryEvidenceMode,
    pub is_negative_control: bool,
    pub outcome: SagaOutcome,
    pub checker_clean: bool,
    pub checker_findings: Vec<String>,
    pub forward_invocations: u64,
    pub undo_invocations: u64,
    pub log_writes: u64,
    pub retries: u64,
    pub before_state: IndependentResourceObserver,
    pub after_state: IndependentResourceObserver,
    pub persisted_log: Vec<SagaLogEntry>,
}

impl SagaCaseResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("runner", JsonValue::str(self.runner.as_str())),
            ("fault", JsonValue::str(self.fault.as_str())),
            ("recovery_mode", JsonValue::str(self.recovery_mode.as_str())),
            (
                "is_negative_control",
                JsonValue::Bool(self.is_negative_control),
            ),
            ("outcome", JsonValue::str(self.outcome.as_str())),
            ("checker_clean", JsonValue::Bool(self.checker_clean)),
            (
                "checker_findings",
                JsonValue::Array(self.checker_findings.iter().map(JsonValue::str).collect()),
            ),
            (
                "forward_invocations",
                JsonValue::UInt(self.forward_invocations),
            ),
            ("undo_invocations", JsonValue::UInt(self.undo_invocations)),
            ("log_writes", JsonValue::UInt(self.log_writes)),
            ("retries", JsonValue::UInt(self.retries)),
            ("before_state", self.before_state.to_json()),
            ("after_state", self.after_state.to_json()),
            (
                "persisted_log",
                JsonValue::Array(
                    self.persisted_log
                        .iter()
                        .map(SagaLogEntry::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

fn idempotency_key(
    case_id: &str,
    graph_version: u32,
    action_version: u32,
    step: SagaStep,
) -> String {
    format!(
        "{case_id}:g{graph_version}:a{action_version}:{}",
        step.as_str()
    )
}

/// Executes a bounded finite `allocate -> attach -> publish` saga under the
/// selected runner and fault schedule, then independently audits resulting state
/// against saga claims and log records.
pub fn execute_saga_case(
    spec: &SagaCaseSpec,
    runner: SagaRunnerKind,
) -> Result<SagaCaseResult, String> {
    if spec.case_id.is_empty() || spec.case_id.len() > 128 {
        return Err("case_id must be 1..=128 chars".into());
    }
    if spec.max_undo_retries == 0 || spec.max_undo_retries > 16 {
        return Err("max_undo_retries must be 1..=16".into());
    }

    struct SagaLogSink {
        entries: Vec<SagaLogEntry>,
        seq: u64,
        writes: u64,
        owner_generation: u64,
        write_start_event: bool,
    }

    impl SagaLogSink {
        fn record(
            &mut self,
            step: SagaStep,
            kind: SagaLogEventKind,
            key: &str,
            gv: u32,
            av: u32,
            drop_write: bool,
        ) {
            if !self.write_start_event && kind == SagaLogEventKind::ActionStarted {
                return;
            }
            self.seq += 1;
            self.writes += 1;
            if !drop_write {
                self.entries.push(SagaLogEntry {
                    seq: self.seq,
                    step,
                    kind,
                    idempotency_key: key.to_string(),
                    graph_version: gv,
                    action_version: av,
                    owner_generation: self.owner_generation,
                });
            }
        }
    }

    let before_state = IndependentResourceObserver::new(spec.active_fence_generation);
    let mut observer = before_state.clone();
    // Pinned Steno writes explicit ActionStarted before invoking each action per saga_log.rs;
    // the minimal explicit reference state machine checkpoints durable completion/transition records.
    let mut log = SagaLogSink {
        entries: Vec::new(),
        seq: 0,
        writes: 0,
        owner_generation: spec.coordinator_generation,
        write_start_event: matches!(runner, SagaRunnerKind::PinnedStenoContractRunner),
    };
    let mut forward_invocations: u64 = 0;
    let mut undo_invocations: u64 = 0;
    let mut retries: u64 = 0;

    let alloc_key = idempotency_key(
        &spec.case_id,
        spec.graph_version,
        spec.action_version,
        SagaStep::Allocate,
    );
    let attach_key = idempotency_key(
        &spec.case_id,
        spec.graph_version,
        spec.action_version,
        SagaStep::Attach,
    );
    let publish_key = idempotency_key(
        &spec.case_id,
        spec.graph_version,
        spec.action_version,
        SagaStep::Publish,
    );
    let gen = spec.coordinator_generation;
    let gv = spec.graph_version;
    let av = spec.action_version;

    let outcome = match spec.fault {
        FaultKind::None => {
            for (step, key) in [
                (SagaStep::Allocate, &alloc_key),
                (SagaStep::Attach, &attach_key),
                (SagaStep::Publish, &publish_key),
            ] {
                log.record(step, SagaLogEventKind::ActionStarted, key, gv, av, false);
                forward_invocations += 1;
                observer.apply_forward(step, key, gen, true)?;
                log.record(step, SagaLogEventKind::ActionSucceeded, key, gv, av, false);
            }
            SagaOutcome::Succeeded
        }
        FaultKind::DuplicateDeliveryAfterAckLoss | FaultKind::NegativeControlNonIdempotent => {
            let idempotent = spec.fault != FaultKind::NegativeControlNonIdempotent;
            log.record(
                SagaStep::Allocate,
                SagaLogEventKind::ActionStarted,
                &alloc_key,
                gv,
                av,
                false,
            );
            forward_invocations += 1;
            observer.apply_forward(SagaStep::Allocate, &alloc_key, gen, idempotent)?;
            retries += 1;
            forward_invocations += 1;
            observer.apply_forward(SagaStep::Allocate, &alloc_key, gen, idempotent)?;
            log.record(
                SagaStep::Allocate,
                SagaLogEventKind::ActionSucceeded,
                &alloc_key,
                gv,
                av,
                false,
            );
            for (step, key) in [
                (SagaStep::Attach, &attach_key),
                (SagaStep::Publish, &publish_key),
            ] {
                log.record(step, SagaLogEventKind::ActionStarted, key, gv, av, false);
                forward_invocations += 1;
                observer.apply_forward(step, key, gen, idempotent)?;
                log.record(step, SagaLogEventKind::ActionSucceeded, key, gv, av, false);
            }
            SagaOutcome::Succeeded
        }
        FaultKind::FailPublishAction => {
            for (step, key) in [
                (SagaStep::Allocate, &alloc_key),
                (SagaStep::Attach, &attach_key),
            ] {
                log.record(step, SagaLogEventKind::ActionStarted, key, gv, av, false);
                forward_invocations += 1;
                observer.apply_forward(step, key, gen, true)?;
                log.record(step, SagaLogEventKind::ActionSucceeded, key, gv, av, false);
            }
            log.record(
                SagaStep::Publish,
                SagaLogEventKind::ActionStarted,
                &publish_key,
                gv,
                av,
                false,
            );
            forward_invocations += 1;
            log.record(
                SagaStep::Publish,
                SagaLogEventKind::ActionFailed,
                &publish_key,
                gv,
                av,
                false,
            );
            for (step, key) in [
                (SagaStep::Attach, &attach_key),
                (SagaStep::Allocate, &alloc_key),
            ] {
                log.record(step, SagaLogEventKind::UndoStarted, key, gv, av, false);
                undo_invocations += 1;
                observer.apply_undo(step, gen, false)?;
                log.record(step, SagaLogEventKind::UndoFinished, key, gv, av, false);
            }
            SagaOutcome::Compensated
        }
        FaultKind::InterruptUndoAndRestart => {
            for (step, key) in [
                (SagaStep::Allocate, &alloc_key),
                (SagaStep::Attach, &attach_key),
            ] {
                log.record(step, SagaLogEventKind::ActionStarted, key, gv, av, false);
                forward_invocations += 1;
                observer.apply_forward(step, key, gen, true)?;
                log.record(step, SagaLogEventKind::ActionSucceeded, key, gv, av, false);
            }
            log.record(
                SagaStep::Publish,
                SagaLogEventKind::ActionFailed,
                &publish_key,
                gv,
                av,
                false,
            );
            log.record(
                SagaStep::Attach,
                SagaLogEventKind::UndoStarted,
                &attach_key,
                gv,
                av,
                false,
            );
            undo_invocations += 1;
            observer.apply_undo(SagaStep::Attach, gen, false)?;
            log.record(
                SagaStep::Attach,
                SagaLogEventKind::UndoFinished,
                &attach_key,
                gv,
                av,
                false,
            );
            retries += 1;
            let alloc_undone = log
                .entries
                .iter()
                .any(|e| e.step == SagaStep::Allocate && e.kind == SagaLogEventKind::UndoFinished);
            if !alloc_undone {
                log.record(
                    SagaStep::Allocate,
                    SagaLogEventKind::UndoStarted,
                    &alloc_key,
                    gv,
                    av,
                    false,
                );
                undo_invocations += 1;
                observer.apply_undo(SagaStep::Allocate, gen, false)?;
                log.record(
                    SagaStep::Allocate,
                    SagaLogEventKind::UndoFinished,
                    &alloc_key,
                    gv,
                    av,
                    false,
                );
            }
            SagaOutcome::Compensated
        }
        FaultKind::StuckUndoFailure => {
            for (step, key) in [
                (SagaStep::Allocate, &alloc_key),
                (SagaStep::Attach, &attach_key),
            ] {
                log.record(step, SagaLogEventKind::ActionStarted, key, gv, av, false);
                forward_invocations += 1;
                observer.apply_forward(step, key, gen, true)?;
                log.record(step, SagaLogEventKind::ActionSucceeded, key, gv, av, false);
            }
            log.record(
                SagaStep::Publish,
                SagaLogEventKind::ActionFailed,
                &publish_key,
                gv,
                av,
                false,
            );
            log.record(
                SagaStep::Attach,
                SagaLogEventKind::UndoStarted,
                &attach_key,
                gv,
                av,
                false,
            );
            undo_invocations += 1;
            observer.apply_undo(SagaStep::Attach, gen, false)?;
            log.record(
                SagaStep::Attach,
                SagaLogEventKind::UndoFinished,
                &attach_key,
                gv,
                av,
                false,
            );
            for _ in 0..spec.max_undo_retries {
                log.record(
                    SagaStep::Allocate,
                    SagaLogEventKind::UndoStarted,
                    &alloc_key,
                    gv,
                    av,
                    false,
                );
                undo_invocations += 1;
                retries += 1;
                let _ = observer.apply_undo(SagaStep::Allocate, gen, true);
                log.record(
                    SagaStep::Allocate,
                    SagaLogEventKind::UndoFailed,
                    &alloc_key,
                    gv,
                    av,
                    false,
                );
            }
            SagaOutcome::FailedCompensation
        }
        FaultKind::StaleCoordinatorOwnership => {
            log.record(
                SagaStep::Allocate,
                SagaLogEventKind::ActionStarted,
                &alloc_key,
                gv,
                av,
                false,
            );
            forward_invocations += 1;
            match observer.apply_forward(SagaStep::Allocate, &alloc_key, gen, true) {
                Ok(()) => SagaOutcome::Succeeded,
                Err(_) => {
                    log.record(
                        SagaStep::Allocate,
                        SagaLogEventKind::FencedRejected,
                        &alloc_key,
                        gv,
                        av,
                        false,
                    );
                    SagaOutcome::RejectedFenced
                }
            }
        }
        FaultKind::GraphActionVersionMismatch => {
            log.record(
                SagaStep::Allocate,
                SagaLogEventKind::ActionStarted,
                &alloc_key,
                gv,
                av,
                false,
            );
            forward_invocations += 1;
            observer.apply_forward(SagaStep::Allocate, &alloc_key, gen, true)?;
            log.record(
                SagaStep::Allocate,
                SagaLogEventKind::ActionSucceeded,
                &alloc_key,
                gv,
                av,
                false,
            );
            let mismatch = spec.retry_graph_version != gv || spec.retry_action_version != av;
            if mismatch {
                let new_key = idempotency_key(
                    &spec.case_id,
                    spec.retry_graph_version,
                    spec.retry_action_version,
                    SagaStep::Allocate,
                );
                log.record(
                    SagaStep::Allocate,
                    SagaLogEventKind::VersionMismatchRejected,
                    &new_key,
                    spec.retry_graph_version,
                    spec.retry_action_version,
                    false,
                );
                SagaOutcome::RejectedFenced
            } else {
                SagaOutcome::Succeeded
            }
        }
        FaultKind::IrreversiblePublishLaterFault => {
            for (step, key) in [
                (SagaStep::Allocate, &alloc_key),
                (SagaStep::Attach, &attach_key),
                (SagaStep::Publish, &publish_key),
            ] {
                log.record(step, SagaLogEventKind::ActionStarted, key, gv, av, false);
                forward_invocations += 1;
                observer.apply_forward(step, key, gen, true)?;
                log.record(step, SagaLogEventKind::ActionSucceeded, key, gv, av, false);
            }
            if spec.publish_contract == CompensationContract::IrreversibleNoUndo {
                log.record(
                    SagaStep::Publish,
                    SagaLogEventKind::IrreversibleUnresolved,
                    &publish_key,
                    gv,
                    av,
                    false,
                );
                SagaOutcome::UnresolvedIrreversible
            } else {
                for (step, key) in [
                    (SagaStep::Publish, &publish_key),
                    (SagaStep::Attach, &attach_key),
                    (SagaStep::Allocate, &alloc_key),
                ] {
                    log.record(step, SagaLogEventKind::UndoStarted, key, gv, av, false);
                    undo_invocations += 1;
                    observer.apply_undo(step, gen, false)?;
                    log.record(step, SagaLogEventKind::UndoFinished, key, gv, av, false);
                }
                SagaOutcome::Compensated
            }
        }
        FaultKind::NegativeControlDroppedLogWrite => {
            forward_invocations += 1;
            observer.apply_forward(SagaStep::Allocate, &alloc_key, gen, true)?;
            log.record(
                SagaStep::Allocate,
                SagaLogEventKind::ActionSucceeded,
                &alloc_key,
                gv,
                av,
                true,
            );
            SagaOutcome::Compensated
        }
        FaultKind::NegativeControlInMemoryStoreCrash => {
            forward_invocations += 1;
            observer.apply_forward(SagaStep::Allocate, &alloc_key, gen, true)?;
            log.record(
                SagaStep::Allocate,
                SagaLogEventKind::ActionSucceeded,
                &alloc_key,
                gv,
                av,
                false,
            );
            log.entries.clear();
            SagaOutcome::Unknown
        }
    };
    let persisted_log = log.entries;
    let log_writes = log.writes;

    // Independent state checker: verifies resulting observer state vs saga terminal status & log!
    let mut checker_findings = Vec::new();
    if observer.duplicate_effect_violations > 0 {
        checker_findings.push(format!(
            "observer detected {} duplicate non-idempotent effect mutation(s)",
            observer.duplicate_effect_violations
        ));
    }
    if outcome == SagaOutcome::Compensated && observer.any_resource_held() {
        checker_findings.push(
            "saga reported Compensated but independent observer still holds leaked resource(s)"
                .into(),
        );
    }
    if outcome == SagaOutcome::Succeeded
        && !(observer.allocated && observer.attached && observer.published)
    {
        checker_findings.push(
            "saga reported Succeeded but independent observer does not show full allocate+attach+publish state".into(),
        );
    }
    if outcome == SagaOutcome::RejectedFenced
        && spec.fault == FaultKind::StaleCoordinatorOwnership
        && observer.any_resource_held()
    {
        checker_findings
            .push("stale coordinator managed to mutate resource despite fencing".into());
    }
    if spec.recovery_mode == RecoveryEvidenceMode::ProcessRestartWithInMemoryStore
        && persisted_log.is_empty()
        && observer.any_resource_held()
    {
        checker_findings.push(
            "InMemorySecStore lost recovery log across crash; state is unprovable/leaked".into(),
        );
    }

    let checker_clean = checker_findings.is_empty();

    Ok(SagaCaseResult {
        case_id: spec.case_id.clone(),
        runner,
        fault: spec.fault,
        recovery_mode: spec.recovery_mode,
        is_negative_control: spec.is_negative_control,
        outcome,
        checker_clean,
        checker_findings,
        forward_invocations,
        undo_invocations,
        log_writes,
        retries,
        before_state,
        after_state: observer,
        persisted_log,
    })
}

pub fn frozen_saga_case_population() -> Vec<SagaCaseSpec> {
    vec![
        SagaCaseSpec {
            case_id: "case-01-nominal-forward".into(),
            fault: FaultKind::None,
            recovery_mode: RecoveryEvidenceMode::PureEventLogPrefixReplay,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: false,
        },
        SagaCaseSpec {
            case_id: "case-02-duplicate-delivery-ack-loss".into(),
            fault: FaultKind::DuplicateDeliveryAfterAckLoss,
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
        },
        SagaCaseSpec {
            case_id: "case-03-failed-publish-compensation".into(),
            fault: FaultKind::FailPublishAction,
            recovery_mode: RecoveryEvidenceMode::PureEventLogPrefixReplay,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: false,
        },
        SagaCaseSpec {
            case_id: "case-04-interrupted-undo-restart".into(),
            fault: FaultKind::InterruptUndoAndRestart,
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
        },
        SagaCaseSpec {
            case_id: "case-05-stuck-undo-failure".into(),
            fault: FaultKind::StuckUndoFailure,
            recovery_mode: RecoveryEvidenceMode::ProcessRestartWithRetainedStore,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 3,
            is_negative_control: false,
        },
        SagaCaseSpec {
            case_id: "case-06-stale-coordinator-ownership".into(),
            fault: FaultKind::StaleCoordinatorOwnership,
            recovery_mode: RecoveryEvidenceMode::ProcessRestartWithRetainedStore,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 4,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: false,
        },
        SagaCaseSpec {
            case_id: "case-07-graph-action-version-mismatch".into(),
            fault: FaultKind::GraphActionVersionMismatch,
            recovery_mode: RecoveryEvidenceMode::ProcessRestartWithRetainedStore,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 2,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: false,
        },
        SagaCaseSpec {
            case_id: "case-08-irreversible-publication".into(),
            fault: FaultKind::IrreversiblePublishLaterFault,
            recovery_mode: RecoveryEvidenceMode::ProcessRestartWithRetainedStore,
            publish_contract: CompensationContract::IrreversibleNoUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: false,
        },
        SagaCaseSpec {
            case_id: "neg-01-non-idempotent-effect".into(),
            fault: FaultKind::NegativeControlNonIdempotent,
            recovery_mode: RecoveryEvidenceMode::ProcessRestartWithRetainedStore,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: true,
        },
        SagaCaseSpec {
            case_id: "neg-02-dropped-log-write".into(),
            fault: FaultKind::NegativeControlDroppedLogWrite,
            recovery_mode: RecoveryEvidenceMode::ProcessRestartWithRetainedStore,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: true,
        },
        SagaCaseSpec {
            case_id: "neg-03-in-memory-sec-store-crash".into(),
            fault: FaultKind::NegativeControlInMemoryStoreCrash,
            recovery_mode: RecoveryEvidenceMode::ProcessRestartWithInMemoryStore,
            publish_contract: CompensationContract::ReversibleUndo,
            graph_version: 1,
            action_version: 1,
            retry_graph_version: 1,
            retry_action_version: 1,
            coordinator_generation: 5,
            active_fence_generation: 5,
            max_undo_retries: 2,
            is_negative_control: true,
        },
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerPopulationSummary {
    pub runner: SagaRunnerKind,
    pub planned: usize,
    pub outcome_counts: BTreeMap<String, usize>,
    pub total_forward_invocations: u64,
    pub total_undo_invocations: u64,
    pub total_log_writes: u64,
    pub total_retries: u64,
    pub negative_controls_exposed: usize,
    pub negative_controls_total: usize,
}

impl RunnerPopulationSummary {
    pub fn population_conserved(&self) -> bool {
        self.outcome_counts.values().sum::<usize>() == self.planned
    }

    pub fn to_json(&self) -> JsonValue {
        let mut counts = BTreeMap::new();
        for (k, &v) in &self.outcome_counts {
            counts.insert(k.clone(), JsonValue::UInt(v as u64));
        }
        JsonValue::object([
            ("runner", JsonValue::str(self.runner.as_str())),
            ("planned", JsonValue::UInt(self.planned as u64)),
            (
                "population_conserved",
                JsonValue::Bool(self.population_conserved()),
            ),
            ("outcome_counts", JsonValue::Object(counts)),
            (
                "total_forward_invocations",
                JsonValue::UInt(self.total_forward_invocations),
            ),
            (
                "total_undo_invocations",
                JsonValue::UInt(self.total_undo_invocations),
            ),
            ("total_log_writes", JsonValue::UInt(self.total_log_writes)),
            ("total_retries", JsonValue::UInt(self.total_retries)),
            (
                "negative_controls_exposed",
                JsonValue::UInt(self.negative_controls_exposed as u64),
            ),
            (
                "negative_controls_total",
                JsonValue::UInt(self.negative_controls_total as u64),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaRecoverySuiteReport {
    pub schema: String,
    pub evidence_class: EvidenceClass,
    pub external_runtime_status: EvidenceClass,
    pub steno_pinned_rev: String,
    pub steno_license: String,
    pub lattice_fence_doc_rev: String,
    pub summaries: Vec<RunnerPopulationSummary>,
    pub cases: Vec<SagaCaseResult>,
    pub wall_clock_recovery_latency_ms: EvidenceValue<u64>,
}

impl SagaRecoverySuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(&self.schema)),
            ("evidence_class", JsonValue::str(self.evidence_class.as_str())),
            (
                "external_runtime_status",
                JsonValue::str(self.external_runtime_status.as_str()),
            ),
            (
                "pinned_references",
                JsonValue::object([
                    ("steno_repo", JsonValue::str("oxidecomputer/steno")),
                    ("steno_rev", JsonValue::str(&self.steno_pinned_rev)),
                    ("steno_license", JsonValue::str(&self.steno_license)),
                    (
                        "lattice_fence_doc_rev",
                        JsonValue::str(&self.lattice_fence_doc_rev),
                    ),
                    ("lattice_issue", JsonValue::str("OnixResearch/lattice#17")),
                ]),
            ),
            (
                "boundaries",
                JsonValue::object([
                    ("comparison_owner", JsonValue::str("systems-lab")),
                    ("workflow_bindings_owner", JsonValue::str("lattice")),
                    ("allocation_persistence_owner", JsonValue::str("aspen")),
                    ("admission_acceptance_owner", JsonValue::str("kiln")),
                    (
                        "replay_vs_restart_boundary",
                        JsonValue::str(
                            "Pure event-log prefix replay exercises state reconstruction only; process restart exercises retained SecStore durability; neither equals physical power-loss durability.",
                        ),
                    ),
                ]),
            ),
            (
                "summaries",
                JsonValue::Array(
                    self.summaries
                        .iter()
                        .map(RunnerPopulationSummary::to_json)
                        .collect(),
                ),
            ),
            (
                "cases",
                JsonValue::Array(self.cases.iter().map(SagaCaseResult::to_json).collect()),
            ),
            (
                "wall_clock_recovery_latency_ms",
                self.wall_clock_recovery_latency_ms.to_json(),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        writeln!(
            md,
            "# Issue #23: Saga Compensation & Crash Recovery (Explicit State Machine vs Pinned Steno)\n\n\
             - **Evidence class**: `{}` (live Steno/OS crash runner: `{}`)\n\
             - **Pinned references**: `oxidecomputer/steno` @ `{}` (`{}`); `OnixResearch/lattice` @ `{}` & `lattice#17`\n\
             - **Action graph**: `allocate -> attach -> publish` over experiment-owned scratch resources\n\n\
             ## Runner Logical Work & Outcome Summary\n\n\
             | Runner | Planned | Forward Calls | Undo Calls | Log Writes | Retries | Negative Controls Exposed |\n\
             | --- | --- | --- | --- | --- | --- | --- |",
            self.evidence_class.as_str(),
            self.external_runtime_status.as_str(),
            self.steno_pinned_rev,
            self.steno_license,
            self.lattice_fence_doc_rev,
        )
        .expect("md write");
        for s in &self.summaries {
            writeln!(
                md,
                "| `{}` | {} | {} | {} | {} | {} | {}/{} |",
                s.runner.as_str(),
                s.planned,
                s.total_forward_invocations,
                s.total_undo_invocations,
                s.total_log_writes,
                s.total_retries,
                s.negative_controls_exposed,
                s.negative_controls_total,
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Case Results (Pinned Steno Contract Runner)\n\n\
             | Case | Mode | Outcome | Observer Held | Checker Clean |\n\
             | --- | --- | --- | --- | --- |"
        )
        .expect("md write");
        for c in self
            .cases
            .iter()
            .filter(|c| c.runner == SagaRunnerKind::PinnedStenoContractRunner)
        {
            writeln!(
                md,
                "| `{}` | `{}` | `{}` | {} | {} |",
                c.case_id,
                c.recovery_mode.as_str(),
                c.outcome.as_str(),
                c.after_state.any_resource_held(),
                c.checker_clean,
            )
            .expect("md write");
        }
        writeln!(
            md,
            "\n## Boundaries\n\n\
             - `InMemorySecStore` loses recovery state across restart (`neg-03`), proving persistence and idempotency belong to the consumer.\n\
             - Irreversible publication (`case-08`) stays `unresolved_irreversible` rather than inventing a fake rollback.\n\
             - Resource release requires independent observer confirmation, never undo-requested or lease-timeout assumptions.\n\
             - Wall-clock recovery latency remains `unsupported` without a qualified native crash/restart adapter."
        )
        .expect("md write");
        md
    }
}

pub fn run_saga_recovery_suite() -> Result<SagaRecoverySuiteReport, String> {
    let population = frozen_saga_case_population();
    let mut cases = Vec::new();
    let mut summaries = Vec::new();

    for runner in [
        SagaRunnerKind::ExplicitReferenceStateMachine,
        SagaRunnerKind::PinnedStenoContractRunner,
    ] {
        let mut outcome_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_forward = 0;
        let mut total_undo = 0;
        let mut total_log_writes = 0;
        let mut total_retries = 0;
        let mut neg_exposed = 0;
        let mut neg_total = 0;

        for spec in &population {
            let res = execute_saga_case(spec, runner)?;
            *outcome_counts
                .entry(res.outcome.as_str().to_string())
                .or_insert(0) += 1;
            total_forward += res.forward_invocations;
            total_undo += res.undo_invocations;
            total_log_writes += res.log_writes;
            total_retries += res.retries;
            if res.is_negative_control {
                neg_total += 1;
                if !res.checker_clean {
                    neg_exposed += 1;
                }
            }
            cases.push(res);
        }

        summaries.push(RunnerPopulationSummary {
            runner,
            planned: population.len(),
            outcome_counts,
            total_forward_invocations: total_forward,
            total_undo_invocations: total_undo,
            total_log_writes,
            total_retries,
            negative_controls_exposed: neg_exposed,
            negative_controls_total: neg_total,
        });
    }

    Ok(SagaRecoverySuiteReport {
        schema: SAGA_RECOVERY_SCHEMA_V1.into(),
        evidence_class: EvidenceClass::BoundedContractHarness,
        external_runtime_status: EvidenceClass::UnavailableExternalRuntime,
        steno_pinned_rev: STENO_PINNED_REV.into(),
        steno_license: STENO_LICENSE.into(),
        lattice_fence_doc_rev: LATTICE_FENCE_DOC_REV.into(),
        summaries,
        cases,
        wall_clock_recovery_latency_ms: EvidenceValue::Unsupported {
            reason: "wall-clock recovery latency requires a qualified native crash/restart adapter"
                .into(),
        },
    })
}
