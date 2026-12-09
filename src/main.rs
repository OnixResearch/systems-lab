//! Imperative shell: CLI parsing, report serialization, filesystem effects.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use systems_lab::artifact_readiness::run_artifact_readiness_suite;
use systems_lab::causal_backpressure::run_causal_backpressure_suite;
use systems_lab::cgroup_isolation::run_cgroup_isolation_suite;
use systems_lab::checkpoint_custody::{
    run_checkpoint_custody_suite, AuditVerdict, HealthProbePhase, HealthProbePolicy,
    ObservedTargetState, DEFAULT_LINK_BANDWIDTH_MBPS, DEFAULT_MAX_TRANSFER_BYTES,
    DEFAULT_TRANSFER_TIMEOUT_SECS,
};
use systems_lab::checkpoint_custody_shell::{
    execute_audit_checkpoint_custody, execute_plan_health_probe, execute_snapshot_checkpoint,
    write_new_file, AuditCommandConfig, HashMode, HealthProbeCommandConfig, ProtectedHardlinksFlag,
    SnapshotCommandConfig,
};
use systems_lab::composition::run_composition_pilot;
use systems_lab::distributed_serving::run_distributed_serving_suite;
use systems_lab::durable_benchmark::run_durable_benchmark_suite;
use systems_lab::ebpf_bundles::run_ebpf_bundles_suite;
use systems_lab::evidence::{run_manifest_validation_suite, scan_for_forbidden_content};
use systems_lab::fairness::run_fairness_suite;
use systems_lab::hubris_supervision::run_hubris_supervision_suite;
use systems_lab::json::JsonValue;
use systems_lab::latent_wire_custody::{
    run_latent_wire_custody_disabled_receipt, run_latent_wire_custody_suite,
};
use systems_lab::lifecycle_accounting::run_lifecycle_accounting_suite;
use systems_lab::live_assertions::run_live_assertions_suite;
use systems_lab::macos_vmm_parity::run_macos_vmm_parity_suite;
use systems_lab::native_tools::run_native_tools_suite;
use systems_lab::postmortem_tokio::run_postmortem_tokio_suite;
use systems_lab::probe_overhead::run_probe_overhead_suite;
use systems_lab::protected_eval::run_protected_eval_suite;
use systems_lab::recovery::run_recovery_suite;
use systems_lab::renews_sqlite_gc::run_renews_sqlite_gc_suite;
use systems_lab::rivet_worker_loss::run_rivet_worker_loss_suite;
use systems_lab::rlm_offloading::run_rlm_offloading_suite;
use systems_lab::saga_recovery::run_saga_recovery_suite;
use systems_lab::serving_fixture::run_serving_fixture_suite;
use systems_lab::sha256::sha256_hex;
use systems_lab::slime_nntp_catchup::run_slime_nntp_catchup_suite;
use systems_lab::storage::run_storage_suite;
use systems_lab::task_allocation::run_task_allocation_suite;
use systems_lab::throughput::run_throughput_suite;
use systems_lab::tokio_scheduling::run_tokio_scheduling_suite;
use systems_lab::{compare, fixture, ArmResult, Population, Scenario};

const HELP: &str = "Systems Lab: reproducible composition experiments\n\nUsage:\n  systems-lab benchmark --out NEW_DIRECTORY\n  systems-lab serving-fixture --out NEW_DIRECTORY\n  systems-lab composition --out NEW_DIRECTORY\n  systems-lab throughput --out NEW_DIRECTORY\n  systems-lab fairness --out NEW_DIRECTORY\n  systems-lab recovery --out NEW_DIRECTORY\n  systems-lab storage --out NEW_DIRECTORY\n  systems-lab manifest-check --out NEW_DIRECTORY\n  systems-lab batch1-suite --out NEW_DIRECTORY\n  systems-lab distributed-serving --out NEW_DIRECTORY\n  systems-lab protected-eval --out NEW_DIRECTORY\n  systems-lab lifecycle-accounting --out NEW_DIRECTORY\n  systems-lab durable-benchmark --out NEW_DIRECTORY\n  systems-lab artifact-readiness --out NEW_DIRECTORY\n  systems-lab native-tools --out NEW_DIRECTORY\n  systems-lab task-allocation --out NEW_DIRECTORY\n  systems-lab batch2-suite --out NEW_DIRECTORY\n  systems-lab live-assertions --out NEW_DIRECTORY\n  systems-lab causal-backpressure --out NEW_DIRECTORY\n  systems-lab cgroup-isolation --out NEW_DIRECTORY\n  systems-lab ebpf-bundles --out NEW_DIRECTORY\n  systems-lab probe-overhead --out NEW_DIRECTORY\n  systems-lab postmortem-tokio --out NEW_DIRECTORY\n  systems-lab hubris-supervision --out NEW_DIRECTORY\n  systems-lab batch3-suite --out NEW_DIRECTORY\n  systems-lab tokio-scheduling --out NEW_DIRECTORY\n  systems-lab saga-recovery --out NEW_DIRECTORY\n  systems-lab rlm-offloading --out NEW_DIRECTORY\n  systems-lab macos-vmm-parity --out NEW_DIRECTORY\n  systems-lab slime-nntp-catchup --out NEW_DIRECTORY\n  systems-lab renews-sqlite-gc --out NEW_DIRECTORY\n  systems-lab rivet-worker-loss --out NEW_DIRECTORY\n  systems-lab batch4-suite --out NEW_DIRECTORY\n  systems-lab latent-wire-custody [--enable-experiment] --out NEW_DIRECTORY\n  systems-lab checkpoint-custody-suite --out NEW_DIRECTORY\n  systems-lab snapshot-checkpoint --dir DIR [--label LABEL] [--hash-mode full|manifests-only] --out NEW_DIRECTORY\n  systems-lab audit-checkpoint-custody --base-dir DIR --clone-dir DIR [options...] --out NEW_DIRECTORY\n  systems-lab plan-health-probe --phase pre-restart|post-restart --requested-model LABEL --observed STATE [options...] --out NEW_DIRECTORY\n  systems-lab --help\n\nThe output directory must not exist; its parent must exist.\n`benchmark` writes inputs.json, results.json, summary.md, then COMPLETE.\nBatch 1, Batch 2, Batch 3, and Batch 4 commands write bounded JSON/Markdown artifacts, manifest.json (SHA-256), then COMPLETE.\nAll local timings are simulated logical ticks or bounded contract harnesses, not live physical latency.\n";

enum Command {
    Help,
    Benchmark(PathBuf),
    ServingFixture(PathBuf),
    Composition(PathBuf),
    Throughput(PathBuf),
    Fairness(PathBuf),
    Recovery(PathBuf),
    Storage(PathBuf),
    ManifestCheck(PathBuf),
    Batch1Suite(PathBuf),
    DistributedServing(PathBuf),
    ProtectedEval(PathBuf),
    LifecycleAccounting(PathBuf),
    DurableBenchmark(PathBuf),
    ArtifactReadiness(PathBuf),
    NativeTools(PathBuf),
    TaskAllocation(PathBuf),
    Batch2Suite(PathBuf),
    LiveAssertions(PathBuf),
    CausalBackpressure(PathBuf),
    CgroupIsolation(PathBuf),
    EbpfBundles(PathBuf),
    ProbeOverhead(PathBuf),
    PostmortemTokio(PathBuf),
    HubrisSupervision(PathBuf),
    Batch3Suite(PathBuf),
    TokioScheduling(PathBuf),
    SagaRecovery(PathBuf),
    RlmOffloading(PathBuf),
    MacosVmmParity(PathBuf),
    SlimeNntpCatchup(PathBuf),
    RenewsSqliteGc(PathBuf),
    RivetWorkerLoss(PathBuf),
    Batch4Suite(PathBuf),
    LatentWireCustody {
        out: PathBuf,
        enable_experiment: bool,
    },
    CheckpointCustodySuite(PathBuf),
    SnapshotCheckpoint(SnapshotCommandConfig),
    AuditCheckpointCustody(Box<AuditCommandConfig>),
    PlanHealthProbe(HealthProbeCommandConfig),
}

fn next_flag_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    let next_idx = *idx + 1;
    let Some(val) = args.get(next_idx) else {
        return Err(format!("missing value for `{flag}`"));
    };
    if val.is_empty() || val.starts_with('-') {
        return Err(format!("invalid value `{val}` for `{flag}`"));
    }
    *idx = next_idx + 1;
    Ok(val.as_str())
}

fn parse_int_flag<T>(args: &[String], idx: &mut usize, flag: &str) -> Result<T, String>
where
    T: std::str::FromStr,
{
    let raw = next_flag_value(args, idx, flag)?;
    raw.parse::<T>()
        .map_err(|_| format!("invalid {flag} `{raw}`"))
}

struct HealthProbePolicyArgs {
    connect_timeout_secs: u64,
    request_timeout_secs: u64,
    subprocess_guard_slack_secs: u64,
    poll_interval_secs: u64,
    overall_deadline_secs: u64,
    reuse_hot_target: bool,
}

impl HealthProbePolicyArgs {
    fn from_default() -> Self {
        let default_hp = HealthProbePolicy::dual_spark_vllm_default();
        Self {
            connect_timeout_secs: default_hp.connect_timeout_secs(),
            request_timeout_secs: default_hp.request_timeout_secs(),
            subprocess_guard_slack_secs: default_hp.subprocess_guard_slack_secs(),
            poll_interval_secs: default_hp.poll_interval_secs(),
            overall_deadline_secs: default_hp.overall_deadline_secs(),
            reuse_hot_target: default_hp.reuse_hot_target(),
        }
    }

    fn try_parse_flag(
        &mut self,
        flag: &str,
        args: &[String],
        idx: &mut usize,
    ) -> Result<bool, String> {
        match flag {
            "--connect-timeout-secs" => {
                self.connect_timeout_secs = parse_int_flag(args, idx, flag)?
            }
            "--request-timeout-secs" => {
                self.request_timeout_secs = parse_int_flag(args, idx, flag)?
            }
            "--subprocess-guard-slack-secs" => {
                self.subprocess_guard_slack_secs = parse_int_flag(args, idx, flag)?;
            }
            "--poll-interval-secs" => self.poll_interval_secs = parse_int_flag(args, idx, flag)?,
            "--overall-deadline-secs" => {
                self.overall_deadline_secs = parse_int_flag(args, idx, flag)?;
            }
            "--reuse-hot-target" => {
                let raw = next_flag_value(args, idx, flag)?;
                self.reuse_hot_target = parse_bool_flag(raw, flag)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn build(self) -> Result<HealthProbePolicy, String> {
        HealthProbePolicy::new(
            self.connect_timeout_secs,
            self.request_timeout_secs,
            self.subprocess_guard_slack_secs,
            self.poll_interval_secs,
            self.overall_deadline_secs,
            self.reuse_hot_target,
        )
        .map_err(|e| format!("{}: {}", e.code(), e.detail()))
    }
}

fn parse_bool_flag(raw: &str, flag: &str) -> Result<bool, String> {
    match raw {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(format!(
            "invalid boolean `{raw}` for `{flag}` (use true|false)"
        )),
    }
}

fn parse_hash_mode_flag(raw: &str) -> Result<HashMode, String> {
    match raw {
        "full" => Ok(HashMode::Full),
        "manifests-only" => Ok(HashMode::ManifestsOnly),
        _ => Err(format!(
            "invalid --hash-mode `{raw}` (expected `full` or `manifests-only`)"
        )),
    }
}

fn parse_protected_hardlinks_flag(raw: &str) -> Result<ProtectedHardlinksFlag, String> {
    match raw {
        "auto" => Ok(ProtectedHardlinksFlag::Auto),
        "enforced" => Ok(ProtectedHardlinksFlag::Enforced),
        "disabled" => Ok(ProtectedHardlinksFlag::Disabled),
        _ => Err(format!(
            "invalid --protected-hardlinks `{raw}` (expected `auto`, `enforced`, or `disabled`)"
        )),
    }
}

fn parse_snapshot_checkpoint(args: &[String]) -> Result<Command, String> {
    let mut dir: Option<PathBuf> = None;
    let mut label = String::from("checkpoint");
    let mut hash_mode = HashMode::Full;
    let mut out: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--dir" => dir = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?)),
            "--label" => label = next_flag_value(args, &mut i, flag)?.to_string(),
            "--hash-mode" => {
                hash_mode = parse_hash_mode_flag(next_flag_value(args, &mut i, flag)?)?
            }
            "--out" => out = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?)),
            other => return Err(format!("unknown flag `{other}` for `snapshot-checkpoint`")),
        }
    }

    let dir = dir.ok_or_else(|| "snapshot-checkpoint requires `--dir DIR`".to_string())?;
    let out =
        out.ok_or_else(|| "snapshot-checkpoint requires `--out NEW_DIRECTORY`".to_string())?;
    Ok(Command::SnapshotCheckpoint(SnapshotCommandConfig {
        dir,
        label,
        hash_mode,
        out,
    }))
}

fn parse_audit_checkpoint_custody(args: &[String]) -> Result<Command, String> {
    let mut base_dir: Option<PathBuf> = None;
    let mut clone_dir: Option<PathBuf> = None;
    let mut base_label = String::from("base");
    let mut clone_label = String::from("clone");
    let mut parent_before_manifest: Option<PathBuf> = None;
    let mut parent_after_dir: Option<PathBuf> = None;
    let mut clone_manifest_override: Option<PathBuf> = None;
    let mut caller_uid: Option<u32> = None;
    let mut protected_hardlinks = ProtectedHardlinksFlag::Auto;
    let mut hash_mode = HashMode::Full;
    let mut required_clone_files: Vec<String> = Vec::new();
    let mut no_default_required = false;
    let mut max_transfer_bytes = DEFAULT_MAX_TRANSFER_BYTES;
    let mut link_bandwidth_mbps = DEFAULT_LINK_BANDWIDTH_MBPS;
    let mut transfer_timeout_secs = DEFAULT_TRANSFER_TIMEOUT_SECS;

    let mut hp_args = HealthProbePolicyArgs::from_default();
    let mut out: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        if hp_args.try_parse_flag(flag, args, &mut i)? {
            continue;
        }
        match flag {
            "--base-dir" => base_dir = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?)),
            "--clone-dir" => clone_dir = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?)),
            "--base-label" => base_label = next_flag_value(args, &mut i, flag)?.to_string(),
            "--clone-label" => clone_label = next_flag_value(args, &mut i, flag)?.to_string(),
            "--parent-before-manifest" => {
                parent_before_manifest = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?));
            }
            "--parent-after-dir" => {
                parent_after_dir = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?));
            }
            "--clone-manifest" => {
                clone_manifest_override = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?));
            }
            "--caller-uid" => caller_uid = Some(parse_int_flag(args, &mut i, flag)?),
            "--protected-hardlinks" => {
                protected_hardlinks =
                    parse_protected_hardlinks_flag(next_flag_value(args, &mut i, flag)?)?;
            }
            "--hash-mode" => {
                hash_mode = parse_hash_mode_flag(next_flag_value(args, &mut i, flag)?)?;
            }
            "--require-file" => {
                required_clone_files.push(next_flag_value(args, &mut i, flag)?.to_string());
            }
            "--no-default-required-files" => {
                no_default_required = true;
                i += 1;
            }
            "--max-transfer-bytes" => max_transfer_bytes = parse_int_flag(args, &mut i, flag)?,
            "--link-bandwidth-mbps" => link_bandwidth_mbps = parse_int_flag(args, &mut i, flag)?,
            "--transfer-timeout-secs" => {
                transfer_timeout_secs = parse_int_flag(args, &mut i, flag)?;
            }
            "--out" => out = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?)),
            other => {
                return Err(format!(
                    "unknown flag `{other}` for `audit-checkpoint-custody`"
                ))
            }
        }
    }

    let base_dir =
        base_dir.ok_or_else(|| "audit-checkpoint-custody requires `--base-dir DIR`".to_string())?;
    let clone_dir = clone_dir
        .ok_or_else(|| "audit-checkpoint-custody requires `--clone-dir DIR`".to_string())?;
    let out =
        out.ok_or_else(|| "audit-checkpoint-custody requires `--out NEW_DIRECTORY`".to_string())?;
    if required_clone_files.is_empty() && !no_default_required {
        required_clone_files.push("model.safetensors.index.json".to_string());
    }
    let health_policy = hp_args.build()?;

    Ok(Command::AuditCheckpointCustody(Box::new(
        AuditCommandConfig {
            base_dir,
            clone_dir,
            base_label,
            clone_label,
            parent_before_manifest,
            parent_after_dir,
            clone_manifest_override,
            caller_uid,
            protected_hardlinks,
            hash_mode,
            required_clone_files,
            max_transfer_bytes,
            link_bandwidth_mbps,
            transfer_timeout_secs,
            health_policy,
            out,
        },
    )))
}

fn parse_plan_health_probe(args: &[String]) -> Result<Command, String> {
    let mut hp_args = HealthProbePolicyArgs::from_default();

    let mut phase: Option<HealthProbePhase> = None;
    let mut requested_model_label: Option<String> = None;
    let mut elapsed_secs: u64 = 0;
    let mut observed_kind: Option<String> = None;
    let mut served_model_label: Option<String> = None;
    let mut container_pid: u32 = 0;
    let mut http_status: u16 = 500;
    let mut out: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        if hp_args.try_parse_flag(flag, args, &mut i)? {
            continue;
        }
        match flag {
            "--phase" => {
                let raw = next_flag_value(args, &mut i, flag)?;
                phase = Some(match raw {
                    "pre-restart" => HealthProbePhase::PreRestartHotCheck,
                    "post-restart" => HealthProbePhase::PostRestartWait,
                    _ => {
                        return Err(format!(
                            "invalid --phase `{raw}` (expected `pre-restart` or `post-restart`)"
                        ))
                    }
                });
            }
            "--requested-model" => {
                requested_model_label = Some(next_flag_value(args, &mut i, flag)?.to_string());
            }
            "--elapsed-secs" => elapsed_secs = parse_int_flag(args, &mut i, flag)?,
            "--observed" => {
                observed_kind = Some(next_flag_value(args, &mut i, flag)?.to_string());
            }
            "--served-model" => {
                served_model_label = Some(next_flag_value(args, &mut i, flag)?.to_string());
            }
            "--container-pid" => container_pid = parse_int_flag(args, &mut i, flag)?,
            "--http-status" => http_status = parse_int_flag(args, &mut i, flag)?,
            "--out" => out = Some(PathBuf::from(next_flag_value(args, &mut i, flag)?)),
            other => return Err(format!("unknown flag `{other}` for `plan-health-probe`")),
        }
    }

    let phase = phase.ok_or_else(|| {
        "plan-health-probe requires `--phase pre-restart|post-restart`".to_string()
    })?;
    let requested_model_label = requested_model_label
        .ok_or_else(|| "plan-health-probe requires `--requested-model LABEL`".to_string())?;
    let observed_str =
        observed_kind.ok_or_else(|| "plan-health-probe requires `--observed STATE`".to_string())?;
    let out = out.ok_or_else(|| "plan-health-probe requires `--out NEW_DIRECTORY`".to_string())?;

    let observed = match observed_str.as_str() {
        "healthy" => ObservedTargetState::Healthy {
            served_model_label: served_model_label.ok_or_else(|| {
                "plan-health-probe `--observed healthy` requires `--served-model LABEL`".to_string()
            })?,
            container_pid,
        },
        "http-error" => ObservedTargetState::HttpError {
            status_code: http_status,
        },
        "connection-refused" => ObservedTargetState::ConnectionRefused,
        "timed-out" => ObservedTargetState::TimedOut,
        "malformed" => ObservedTargetState::MalformedPayload,
        other => {
            return Err(format!(
                "invalid --observed `{other}` (expected healthy|http-error|connection-refused|timed-out|malformed)"
            ))
        }
    };

    let policy = hp_args.build()?;

    Ok(Command::PlanHealthProbe(HealthProbeCommandConfig {
        policy,
        phase,
        requested_model_label,
        elapsed_secs,
        observed,
        out,
    }))
}

fn parse(args: &[String]) -> Result<Command, String> {
    if let Some((first, rest)) = args.split_first() {
        match first.as_str() {
            "snapshot-checkpoint" => return parse_snapshot_checkpoint(rest),
            "audit-checkpoint-custody" => return parse_audit_checkpoint_custody(rest),
            "plan-health-probe" => return parse_plan_health_probe(rest),
            _ => {}
        }
    }
    match args {
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [command, flag, path]
            if flag == "--out" && !path.is_empty() && !path.starts_with('-') =>
        {
            let out = PathBuf::from(path);
            match command.as_str() {
                "benchmark" => Ok(Command::Benchmark(out)),
                "serving-fixture" => Ok(Command::ServingFixture(out)),
                "composition" => Ok(Command::Composition(out)),
                "throughput" => Ok(Command::Throughput(out)),
                "fairness" => Ok(Command::Fairness(out)),
                "recovery" => Ok(Command::Recovery(out)),
                "storage" => Ok(Command::Storage(out)),
                "manifest-check" => Ok(Command::ManifestCheck(out)),
                "batch1-suite" => Ok(Command::Batch1Suite(out)),
                "distributed-serving" => Ok(Command::DistributedServing(out)),
                "protected-eval" => Ok(Command::ProtectedEval(out)),
                "lifecycle-accounting" => Ok(Command::LifecycleAccounting(out)),
                "durable-benchmark" => Ok(Command::DurableBenchmark(out)),
                "artifact-readiness" => Ok(Command::ArtifactReadiness(out)),
                "native-tools" => Ok(Command::NativeTools(out)),
                "task-allocation" => Ok(Command::TaskAllocation(out)),
                "batch2-suite" => Ok(Command::Batch2Suite(out)),
                "live-assertions" => Ok(Command::LiveAssertions(out)),
                "causal-backpressure" => Ok(Command::CausalBackpressure(out)),
                "cgroup-isolation" => Ok(Command::CgroupIsolation(out)),
                "ebpf-bundles" => Ok(Command::EbpfBundles(out)),
                "probe-overhead" => Ok(Command::ProbeOverhead(out)),
                "postmortem-tokio" => Ok(Command::PostmortemTokio(out)),
                "hubris-supervision" => Ok(Command::HubrisSupervision(out)),
                "batch3-suite" => Ok(Command::Batch3Suite(out)),
                "tokio-scheduling" => Ok(Command::TokioScheduling(out)),
                "saga-recovery" => Ok(Command::SagaRecovery(out)),
                "rlm-offloading" => Ok(Command::RlmOffloading(out)),
                "macos-vmm-parity" => Ok(Command::MacosVmmParity(out)),
                "slime-nntp-catchup" => Ok(Command::SlimeNntpCatchup(out)),
                "renews-sqlite-gc" => Ok(Command::RenewsSqliteGc(out)),
                "rivet-worker-loss" => Ok(Command::RivetWorkerLoss(out)),
                "batch4-suite" => Ok(Command::Batch4Suite(out)),
                "latent-wire-custody" => Ok(Command::LatentWireCustody {
                    out,
                    enable_experiment: false,
                }),
                "checkpoint-custody-suite" => Ok(Command::CheckpointCustodySuite(out)),
                _ => Err(format!("unknown command `{command}`")),
            }
        }
        [command, flag1, flag2, path]
            if command == "latent-wire-custody"
                && flag1 == "--enable-experiment"
                && flag2 == "--out"
                && !path.is_empty()
                && !path.starts_with('-') =>
        {
            Ok(Command::LatentWireCustody {
                out: PathBuf::from(path),
                enable_experiment: true,
            })
        }
        [command, flag1, path, flag2]
            if command == "latent-wire-custody"
                && flag1 == "--out"
                && !path.is_empty()
                && !path.starts_with('-')
                && flag2 == "--enable-experiment" =>
        {
            Ok(Command::LatentWireCustody {
                out: PathBuf::from(path),
                enable_experiment: true,
            })
        }
        _ => Err(
            "expected `<subcommand> [options...] --out NEW_DIRECTORY` or `--help` (subcommands: benchmark, serving-fixture, composition, throughput, fairness, recovery, storage, manifest-check, batch1-suite, distributed-serving, protected-eval, lifecycle-accounting, durable-benchmark, artifact-readiness, native-tools, task-allocation, batch2-suite, live-assertions, causal-backpressure, cgroup-isolation, ebpf-bundles, probe-overhead, postmortem-tokio, hubris-supervision, batch3-suite, tokio-scheduling, saga-recovery, rlm-offloading, macos-vmm-parity, slime-nntp-catchup, renews-sqlite-gc, rivet-worker-loss, batch4-suite, latent-wire-custody, checkpoint-custody-suite, snapshot-checkpoint, audit-checkpoint-custody, plan-health-probe)"
                .into(),
        ),
    }
}

macro_rules! publish_report_experiment {
    ($path:expr, $id:expr, $runner:path) => {
        publish_single_experiment($path, $id, || {
            let r = $runner()?;
            Ok((r.to_json().to_pretty_string(), r.to_markdown()))
        })
    };
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    let result = match command {
        Command::Help => {
            print!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Command::Benchmark(path) => benchmark(&path),
        Command::ServingFixture(path) => {
            publish_report_experiment!(&path, "issue1-serving-fixture", run_serving_fixture_suite)
        }
        Command::Composition(path) => {
            publish_report_experiment!(&path, "issue2-composition", run_composition_pilot)
        }
        Command::Throughput(path) => {
            publish_report_experiment!(&path, "issue3-throughput", run_throughput_suite)
        }
        Command::Fairness(path) => {
            publish_report_experiment!(&path, "issue4-fairness", run_fairness_suite)
        }
        Command::Recovery(path) => {
            publish_report_experiment!(&path, "issue5-recovery", run_recovery_suite)
        }
        Command::Storage(path) => {
            publish_report_experiment!(&path, "issue6-storage", run_storage_suite)
        }
        Command::ManifestCheck(path) => {
            publish_report_experiment!(
                &path,
                "issue7-manifest-check",
                run_manifest_validation_suite
            )
        }
        Command::Batch1Suite(path) => publish_batch1_suite(&path),
        Command::DistributedServing(path) => {
            publish_report_experiment!(
                &path,
                "issue8-distributed-serving",
                run_distributed_serving_suite
            )
        }
        Command::ProtectedEval(path) => {
            publish_report_experiment!(&path, "issue9-protected-eval", run_protected_eval_suite)
        }
        Command::LifecycleAccounting(path) => {
            publish_report_experiment!(
                &path,
                "issue10-lifecycle-accounting",
                run_lifecycle_accounting_suite
            )
        }
        Command::DurableBenchmark(path) => {
            publish_report_experiment!(
                &path,
                "issue11-durable-benchmark",
                run_durable_benchmark_suite
            )
        }
        Command::ArtifactReadiness(path) => {
            publish_report_experiment!(
                &path,
                "issue12-artifact-readiness",
                run_artifact_readiness_suite
            )
        }
        Command::NativeTools(path) => {
            publish_report_experiment!(&path, "issue13-native-tools", run_native_tools_suite)
        }
        Command::TaskAllocation(path) => {
            publish_report_experiment!(&path, "issue14-task-allocation", run_task_allocation_suite)
        }
        Command::Batch2Suite(path) => publish_batch2_suite(&path),
        Command::LiveAssertions(path) => {
            publish_report_experiment!(&path, "issue15-live-assertions", run_live_assertions_suite)
        }
        Command::CausalBackpressure(path) => {
            publish_report_experiment!(
                &path,
                "issue16-causal-backpressure",
                run_causal_backpressure_suite
            )
        }
        Command::CgroupIsolation(path) => {
            publish_report_experiment!(
                &path,
                "issue17-cgroup-isolation",
                run_cgroup_isolation_suite
            )
        }
        Command::EbpfBundles(path) => {
            publish_report_experiment!(&path, "issue18-ebpf-bundles", run_ebpf_bundles_suite)
        }
        Command::ProbeOverhead(path) => {
            publish_report_experiment!(&path, "issue19-probe-overhead", run_probe_overhead_suite)
        }
        Command::PostmortemTokio(path) => {
            publish_report_experiment!(
                &path,
                "issue20-postmortem-tokio",
                run_postmortem_tokio_suite
            )
        }
        Command::HubrisSupervision(path) => {
            publish_report_experiment!(
                &path,
                "issue21-hubris-supervision",
                run_hubris_supervision_suite
            )
        }
        Command::Batch3Suite(path) => publish_batch3_suite(&path),
        Command::TokioScheduling(path) => {
            publish_report_experiment!(
                &path,
                "issue22-tokio-scheduling",
                run_tokio_scheduling_suite
            )
        }
        Command::SagaRecovery(path) => {
            publish_report_experiment!(&path, "issue23-saga-recovery", run_saga_recovery_suite)
        }
        Command::RlmOffloading(path) => {
            publish_report_experiment!(&path, "issue24-rlm-offloading", run_rlm_offloading_suite)
        }
        Command::MacosVmmParity(path) => {
            publish_report_experiment!(
                &path,
                "issue25-macos-vmm-parity",
                run_macos_vmm_parity_suite
            )
        }
        Command::SlimeNntpCatchup(path) => {
            publish_report_experiment!(
                &path,
                "issue26-slime-nntp-catchup",
                run_slime_nntp_catchup_suite
            )
        }
        Command::RenewsSqliteGc(path) => {
            publish_report_experiment!(
                &path,
                "issue27-renews-sqlite-gc",
                run_renews_sqlite_gc_suite
            )
        }
        Command::RivetWorkerLoss(path) => {
            publish_report_experiment!(
                &path,
                "issue28-rivet-worker-loss",
                run_rivet_worker_loss_suite
            )
        }
        Command::Batch4Suite(path) => publish_batch4_suite(&path),
        Command::LatentWireCustody {
            out,
            enable_experiment,
        } => {
            if enable_experiment {
                publish_report_experiment!(
                    &out,
                    "latent-wire-custody",
                    run_latent_wire_custody_suite
                )
            } else {
                publish_single_experiment(
                    &out,
                    "latent-wire-custody-disabled",
                    run_latent_wire_custody_disabled_receipt,
                )
            }
        }
        Command::CheckpointCustodySuite(out) => {
            publish_report_experiment!(
                &out,
                "checkpoint-custody-suite",
                run_checkpoint_custody_suite
            )
        }
        Command::SnapshotCheckpoint(cfg) => execute_snapshot_checkpoint(&cfg),
        Command::AuditCheckpointCustody(cfg) => match execute_audit_checkpoint_custody(&cfg) {
            Ok(outcome) => {
                print!("{}", outcome.summary_md);
                return match outcome.verdict {
                    AuditVerdict::Pass => ExitCode::SUCCESS,
                    AuditVerdict::FailClosed => ExitCode::FAILURE,
                };
            }
            Err(error) => {
                eprintln!("systems-lab: {error}");
                return ExitCode::FAILURE;
            }
        },
        Command::PlanHealthProbe(cfg) => match execute_plan_health_probe(&cfg) {
            Ok(outcome) => {
                print!("{}", outcome.summary_md);
                return if outcome.decision.is_fail_closed() {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                };
            }
            Err(error) => {
                eprintln!("systems-lab: {error}");
                return ExitCode::FAILURE;
            }
        },
    };
    match result {
        Ok(summary) => {
            print!("{summary}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("systems-lab: {error}");
            ExitCode::FAILURE
        }
    }
}

fn benchmark(path: &Path) -> Result<String, String> {
    let scenario = fixture::shared_serving();
    let results = compare(&scenario)?;
    let inputs = input_json(&scenario);
    let report = report_json(&scenario, &results);
    let summary = summary_markdown(&results);
    fs::create_dir(path).map_err(|error| {
        format!(
            "cannot create new output directory {}: {error}",
            path.display()
        )
    })?;
    for (name, content) in [
        ("inputs.json", inputs.as_str()),
        ("results.json", report.as_str()),
        ("summary.md", summary.as_str()),
    ] {
        write_new_file(&path.join(name), content.as_bytes(), path)?;
    }
    write_new_file(&path.join("COMPLETE"), b"", path)?;
    Ok(summary)
}

fn publish_batch_suite(
    path: &Path,
    schema: &str,
    experiment_id: &str,
    artifacts: &[(&str, String)],
    summary_md: String,
) -> Result<String, String> {
    let mut digests = BTreeMap::new();
    for (name, content) in artifacts {
        scan_for_forbidden_content(name, content)?;
        digests.insert(
            (*name).to_string(),
            JsonValue::str(sha256_hex(content.as_bytes())),
        );
    }
    scan_for_forbidden_content("summary.md", &summary_md)?;
    digests.insert(
        "summary.md".to_string(),
        JsonValue::str(sha256_hex(summary_md.as_bytes())),
    );

    let manifest_json = JsonValue::object([
        ("schema", JsonValue::str(schema)),
        ("experiment_id", JsonValue::str(experiment_id)),
        ("package_version", JsonValue::str(env!("CARGO_PKG_VERSION"))),
        (
            "evidence_class",
            JsonValue::str("bounded_contract_harness"),
        ),
        (
            "external_physical_runtime",
            JsonValue::str("unavailable_external_runtime"),
        ),
        (
            "replay_qualification",
            JsonValue::str("contract_harness_trace_replay_and_deterministic_rerun_only"),
        ),
        (
            "statistical_replication",
            JsonValue::str("none_deterministic_fixture"),
        ),
        (
            "authority_disclaimer",
            JsonValue::str(
                "A valid evidence bundle does not grant execution, reservation, deletion, promotion, or release authority.",
            ),
        ),
        ("artifact_sha256", JsonValue::Object(digests)),
        (
            "complete_marker_sha256",
            JsonValue::str(sha256_hex(b"")),
        ),
    ])
    .to_pretty_string();
    scan_for_forbidden_content("manifest.json", &manifest_json)?;

    fs::create_dir(path).map_err(|error| {
        format!(
            "cannot create new output directory {}: {error}",
            path.display()
        )
    })?;
    for (name, content) in artifacts {
        write_new_file(&path.join(name), content.as_bytes(), path)?;
    }
    write_new_file(&path.join("summary.md"), summary_md.as_bytes(), path)?;
    write_new_file(&path.join("manifest.json"), manifest_json.as_bytes(), path)?;
    write_new_file(&path.join("COMPLETE"), b"", path)?;
    Ok(summary_md)
}

fn publish_single_experiment<F>(
    path: &Path,
    experiment_id: &str,
    build: F,
) -> Result<String, String>
where
    F: FnOnce() -> Result<(String, String), String>,
{
    let (results_json, summary_md) = build()?;
    scan_for_forbidden_content("results.json", &results_json)?;
    scan_for_forbidden_content("summary.md", &summary_md)?;

    let mut digests = BTreeMap::new();
    digests.insert(
        "results.json".to_string(),
        JsonValue::str(sha256_hex(results_json.as_bytes())),
    );
    digests.insert(
        "summary.md".to_string(),
        JsonValue::str(sha256_hex(summary_md.as_bytes())),
    );
    let manifest_json = JsonValue::object([
        ("schema", JsonValue::str("systems-lab.evidence-bundle.v1")),
        ("experiment_id", JsonValue::str(experiment_id)),
        ("package_version", JsonValue::str(env!("CARGO_PKG_VERSION"))),
        (
            "evidence_class",
            JsonValue::str("bounded_contract_harness"),
        ),
        (
            "external_physical_runtime",
            JsonValue::str("unavailable_external_runtime"),
        ),
        (
            "authority_disclaimer",
            JsonValue::str(
                "A valid evidence bundle does not grant execution, reservation, deletion, promotion, or release authority.",
            ),
        ),
        ("artifact_sha256", JsonValue::Object(digests)),
        (
            "complete_marker_sha256",
            JsonValue::str(sha256_hex(b"")),
        ),
    ])
    .to_pretty_string();
    scan_for_forbidden_content("manifest.json", &manifest_json)?;

    fs::create_dir(path).map_err(|error| {
        format!(
            "cannot create new output directory {}: {error}",
            path.display()
        )
    })?;
    write_new_file(&path.join("results.json"), results_json.as_bytes(), path)?;
    write_new_file(&path.join("summary.md"), summary_md.as_bytes(), path)?;
    write_new_file(&path.join("manifest.json"), manifest_json.as_bytes(), path)?;
    write_new_file(&path.join("COMPLETE"), b"", path)?;
    Ok(summary_md)
}

fn publish_batch1_suite(path: &Path) -> Result<String, String> {
    let r1 = run_serving_fixture_suite()?;
    let r2 = run_composition_pilot()?;
    let r3 = run_throughput_suite()?;
    let r4 = run_fairness_suite()?;
    let r5 = run_recovery_suite()?;
    let r6 = run_storage_suite()?;
    let r7 = run_manifest_validation_suite()?;

    let artifacts: Vec<(&str, String)> = vec![
        (
            "issue1-serving-fixture.json",
            r1.to_json().to_pretty_string(),
        ),
        ("issue1-serving-fixture.md", r1.to_markdown()),
        ("issue2-composition.json", r2.to_json().to_pretty_string()),
        ("issue2-composition.md", r2.to_markdown()),
        ("issue3-throughput.json", r3.to_json().to_pretty_string()),
        ("issue3-throughput.md", r3.to_markdown()),
        ("issue4-fairness.json", r4.to_json().to_pretty_string()),
        ("issue4-fairness.md", r4.to_markdown()),
        ("issue5-recovery.json", r5.to_json().to_pretty_string()),
        ("issue5-recovery.md", r5.to_markdown()),
        ("issue6-storage.json", r6.to_json().to_pretty_string()),
        ("issue6-storage.md", r6.to_markdown()),
        (
            "issue7-manifest-check.json",
            r7.to_json().to_pretty_string(),
        ),
        ("issue7-manifest-check.md", r7.to_markdown()),
    ];

    let summary_md = String::from(
        "# Systems Lab Batch 1 (`#1`–`#7`) Bounded Contract Evidence\n\n\
         All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = \"forbid\"`).\n\n\
         - **Local execution class**: `bounded_contract_harness` / `synthetic_ticks`\n\
         - **External live runtimes**: `unavailable_external_runtime` (Spark NixOS, live Kiln/Lattice/Molten daemons, ChaosControl KVM host, Molten physical storage host, and Linux EDAC host hardware are not attached in this workspace and are kept strictly separate from contract evidence)\n\
         - **Wall-clock throughput**: `unsupported` (logical ticks never convert to `tasks/second`)\n\
         - **Authority**: A valid record grants no execution, reservation, deletion, promotion, or release authority.\n\n\
         ## Retained artifacts\n\n\
         | Issue | JSON artifact | Markdown summary | Scope |\n\
         | --- | --- | --- | --- |\n\
         | `#1` | `issue1-serving-fixture.json` | `issue1-serving-fixture.md` | Controlled two-client serving adapter, paired cold/warm trials, delayed readiness, full queue, stale generation, cleanup failure, transfer-free load escape |\n\
         | `#2` | `issue2-composition.json` | `issue2-composition.md` | Kiln/Lattice/Molten identity joins, single-counted residency, no-model/hosted controls, projection vs authoritative races, multi-harness contract, Lockstep drift preflight |\n\
         | `#3` | `issue3-throughput.json` | `issue3-throughput.md` | Independent whole-task acceptance, deduplication, `Unknown` cost coverage, zero-accepted handling, multi-request agent trace replay complete-job metrics |\n\
         | `#4` | `issue4-fairness.json` | `issue4-fairness.md` | Matched-budget fairness families, reservation debit ledger, equal-capacity control, heterogeneous PR #30 / length-aware / PAIR / conditional Dynamo reference arms |\n\
         | `#5` | `issue5-recovery.json` | `issue5-recovery.md` | ChaosControl single-step profile gate, intended vs observed fault reconciliation, Propolis cold-restart/restore/blocked-handoff, Secure Exclaves & revocation/checkpoint cohorts |\n\
         | `#6` | `issue6-storage.json` | `issue6-storage.md` | Molten benchmark rail receipts across logical & opaque cohorts, `Unknown` host instrumentation, protected-object deletion rejection, `retain-current` threshold decision |\n\
         | `#7` | `issue7-manifest-check.json` | `issue7-manifest-check.md` | `systems-lab.manifest.v2`, synthetic re-evaluation, SHA-256 tamper/incomplete/leak checks, cohort compatibility, domain-separated ECC fixtures |\n",
    );

    publish_batch_suite(
        path,
        "systems-lab.batch1-evidence.v1",
        "batch1-issues-1-through-7",
        &artifacts,
        summary_md,
    )
}

fn publish_batch2_suite(path: &Path) -> Result<String, String> {
    let r8 = run_distributed_serving_suite()?;
    let r9 = run_protected_eval_suite()?;
    let r10 = run_lifecycle_accounting_suite()?;
    let r11 = run_durable_benchmark_suite()?;
    let r12 = run_artifact_readiness_suite()?;
    let r13 = run_native_tools_suite()?;
    let r14 = run_task_allocation_suite()?;

    let artifacts: Vec<(&str, String)> = vec![
        (
            "issue8-distributed-serving.json",
            r8.to_json().to_pretty_string(),
        ),
        ("issue8-distributed-serving.md", r8.to_markdown()),
        (
            "issue9-protected-eval.json",
            r9.to_json().to_pretty_string(),
        ),
        ("issue9-protected-eval.md", r9.to_markdown()),
        (
            "issue10-lifecycle-accounting.json",
            r10.to_json().to_pretty_string(),
        ),
        ("issue10-lifecycle-accounting.md", r10.to_markdown()),
        (
            "issue11-durable-benchmark.json",
            r11.to_json().to_pretty_string(),
        ),
        ("issue11-durable-benchmark.md", r11.to_markdown()),
        (
            "issue12-artifact-readiness.json",
            r12.to_json().to_pretty_string(),
        ),
        ("issue12-artifact-readiness.md", r12.to_markdown()),
        (
            "issue13-native-tools.json",
            r13.to_json().to_pretty_string(),
        ),
        ("issue13-native-tools.md", r13.to_markdown()),
        (
            "issue14-task-allocation.json",
            r14.to_json().to_pretty_string(),
        ),
        ("issue14-task-allocation.md", r14.to_markdown()),
    ];

    let summary_md = String::from(
        "# Systems Lab Batch 2 (`#8`–`#14`) Bounded Contract Evidence\n\n\
         All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = \"forbid\"`).\n\n\
         - **Local execution class**: `bounded_contract_harness` / `synthetic_ticks` / `replayed_observations`\n\
         - **External live runtimes**: `unavailable_external_runtime` (DGX Spark/Strix hosts, RoCE/NCCL fabric, OS/container/VM hypervisors, live Molten/Golem daemons, live Nix/hosted cache tiers, live MCP/shell native toolchains, live Campaign/Mneme/Kiln daemons, and instrumented human-review studies are not attached in this workspace and stay strictly separate from contract evidence)\n\
         - **Wall-clock throughput**: `unsupported` (logical ticks never convert to `tok/s`, `tasks/second`, `ops/second`, or saved human minutes)\n\
         - **Authority**: A valid evidence bundle grants no execution, reservation, deletion, promotion, or release authority.\n\n\
         ## Retained artifacts\n\n\
         | Issue | JSON artifact | Markdown summary | Scope |\n\
         | --- | --- | --- | --- |\n\
         | `#8` | `issue8-distributed-serving.json` | `issue8-distributed-serving.md` | Replicated vs ggml RPC TCP/RDMA-fallback vs TP2, isolated trusted network, Qwen3.8-27B vs 2.4T-A95B byte-unit no-go feasibility, Spark TP2 Edge-LLM vs TP3 Hyperflare preflight, two-Spark topology vs 4-bit attention quantization isolation |\n\
         | `#9` | `issue9-protected-eval.json` | `issue9-protected-eval.md` | Vulnerable reference harness vs owner-enforced separated evaluation boundary, SHA-256 freeze, descendant quiescence/quarantine, observer hash-chained journal, 11-case adversarial matrix, fresh-scorer re-evaluation |\n\
         | `#10` | `issue10-lifecycle-accounting.json` | `issue10-lifecycle-accounting.md` | Exclusive priority interval partition (`sum(exclusive) == elapsed`), edge-case traces (duplicates, out-of-order, missing endpoints, clock discontinuity, shared deploy), Inference #11 + Fabric #5 join, RSI #88 low-precision learning-cycle profile, Eunomia default-off semantic folded-stack export |\n\
         | `#11` | `issue11-durable-benchmark.json` | `issue11-durable-benchmark.md` | Single-host process-restart Molten–Golem durability contract, mid-ack & uncertain-outcome interruption, duplicate op-ID idempotency, volatile & queue-ack negative controls, structural cross-runtime ranking guard |\n\
         | `#12` | `issue12-artifact-readiness.json` | `issue12-artifact-readiness.md` | 9-phase readiness decomposition (`Unknown` missing phases), `#10` exclusive conservation, elapsed vs CPU separation, small-bytes/many-files + cold/warm + injected-delay controls, integer quantiles/ECDF, honest `no-go` optimization gate |\n\
         | `#13` | `issue13-native-tools.json` | `issue13-native-tools.md` | Shell vs qualified typed native tools over frozen binaries/evaluator, substitution/warmup rejection, 3 separate cohorts, cancellation vs termination vs capacity release reconciliation, false-success controls, performance-repair gate |\n\
         | `#14` | `issue14-task-allocation.json` | `issue14-task-allocation.md` | `fifo_with_aging`, `priority_deadline_dep_with_aging`, `estimated_marginal_value_v1` (`wait_stop`) under non-fungible budgets charging allocator overhead, blinding, feedback & equal-cost controls, separated human-review & retrospective metrics, decision-log recomputation, promotion-gate failures |\n",
    );

    publish_batch_suite(
        path,
        "systems-lab.batch2-evidence.v1",
        "batch2-issues-8-through-14",
        &artifacts,
        summary_md,
    )
}

fn publish_batch3_suite(path: &Path) -> Result<String, String> {
    let r15 = run_live_assertions_suite()?;
    let r16 = run_causal_backpressure_suite()?;
    let r17 = run_cgroup_isolation_suite()?;
    let r18 = run_ebpf_bundles_suite()?;
    let r19 = run_probe_overhead_suite()?;
    let r20 = run_postmortem_tokio_suite()?;
    let r21 = run_hubris_supervision_suite()?;

    let artifacts: Vec<(&str, String)> = vec![
        (
            "issue15-live-assertions.json",
            r15.to_json().to_pretty_string(),
        ),
        ("issue15-live-assertions.md", r15.to_markdown()),
        (
            "issue16-causal-backpressure.json",
            r16.to_json().to_pretty_string(),
        ),
        ("issue16-causal-backpressure.md", r16.to_markdown()),
        (
            "issue17-cgroup-isolation.json",
            r17.to_json().to_pretty_string(),
        ),
        ("issue17-cgroup-isolation.md", r17.to_markdown()),
        (
            "issue18-ebpf-bundles.json",
            r18.to_json().to_pretty_string(),
        ),
        ("issue18-ebpf-bundles.md", r18.to_markdown()),
        (
            "issue19-probe-overhead.json",
            r19.to_json().to_pretty_string(),
        ),
        ("issue19-probe-overhead.md", r19.to_markdown()),
        (
            "issue20-postmortem-tokio.json",
            r20.to_json().to_pretty_string(),
        ),
        ("issue20-postmortem-tokio.md", r20.to_markdown()),
        (
            "issue21-hubris-supervision.json",
            r21.to_json().to_pretty_string(),
        ),
        ("issue21-hubris-supervision.md", r21.to_markdown()),
    ];

    let summary_md = String::from(
        "# Systems Lab Batch 3 (`#15`–`#21`) Bounded Contract Evidence\n\n\
         All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = \"forbid\"`).\n\n\
         - **Local execution class**: `bounded_contract_harness` / `synthetic_ticks`\n\
         - **External live runtimes**: `unavailable_external_runtime` (executed Syndicate/rs transport & broker, live delegated Linux cgroup v2 & patched `memcg_bpf_ops`/`sched_ext` kernels, live `libbpf`/`wasm-bpf`/Iroh runtimes, live native `usdt`/`tokio-dtrace`/kernel-uprobe/`bpftime` targets, live Linux Tokio core-dump capture & Hansei binary, and live `sp-emu`/Hubris/Humility emulator & physical Oxide hardware are not attached in this workspace and stay strictly separate from contract evidence)\n\
         - **Wall-clock throughput & physical latency**: `unsupported` (logical ticks never convert to `tasks/second`, nanoseconds, silicon timing, or physical security/isolation proofs)\n\
         - **Authority**: A valid evidence bundle grants no execution, reservation, deletion, promotion, or release authority.\n\n\
         ## Retained artifacts\n\n\
         | Issue | JSON artifact | Markdown summary | Scope |\n\
         | --- | --- | --- | --- |\n\
         | `#15` | `issue15-live-assertions.json` | `issue15-live-assertions.md` | Explicit registry subscriptions vs Syndicate (`9fc4d543`) live assertions, snapshot-delta gap freshness, multi-owner first/final visibility, facet teardown, predecessor withdrawal safety, authority fences, static `RelayEntity::sync` gap |\n\
         | `#16` | `issue16-causal-backpressure.json` | `issue16-causal-backpressure.md` | Local queue flow control vs source-attributed causal work credits under matched caps, independent `outstanding == issued - settled` ledger, event vs byte units, 6 workload + cyclic-deadlock scenarios, 4 minimal accounting-bug counterexamples |\n\
         | `#17` | `issue17-cgroup-isolation.json` | `issue17-cgroup-isolation.md` | Session-only vs per-tool child cgroups under matched aggregate budget charging parent headroom, separate CPU/memory comparisons, parent-state sequence oracle, exit-137 vs `memory.events` OOM join, pre-exec enrollment & hint bounds, optional eBPF arm gated `Unsupported` |\n\
         | `#18` | `issue18-ebpf-bundles.json` | `issue18-ebpf-bundles.md` | Capability-scoped CO-RE observation bundles across native `libbpf` vs pinned Wasm controllers over identical BPF bytes, Aspen `1e9c36ed` `BlockedMissingOwnerContract` gap, BTF/helper/map/attach feature matrix, kernel/Wasm/canonical-ABI layout checks, 6 negative controls |\n\
         | `#19` | `issue19-probe-overhead.json` | `issue19-probe-overhead.md` | Untraced control, application oracle (measuring own perturbation), pinned static `usdt` (`a672a47c`) + async `tokio-dtrace` (`91f72de4`) baseline (`terminate`-before-`poll-end`, disabled-probe control, x86-64 vs unqualified ARM), kernel uprobes, and `bpftime` userspace uprobes |\n\
         | `#20` | `issue20-postmortem-tokio.json` | `issue20-postmortem-tokio.md` | Pinned Hansei (`2f7defed`, MPL-2.0) vs ordinary logs/native stacks over frozen external oracle (`channel_wait`, `timer_wait`, `lock_contention`, `blocked_worker`, `benign_parked_idle_worker`, `mid_poll_torn_state`), exact binary/`.tinfo` binding, 5 refusal negative controls |\n\
         | `#21` | `issue21-hubris-supervision.json` | `issue21-hubris-supervision.md` | Pinned `brittonr/hubris` (`7d5b2e62`) / `sp-emu` / Humility cohort with separated compile/boot, emulator-test, and physical-hardware stages, no-fault vs authored faults/restarts, 5 negative controls (stale gen, invalid lease, archive mismatch, incomplete dump, HIF op-budget) |\n",
    );

    publish_batch_suite(
        path,
        "systems-lab.batch3-evidence.v1",
        "batch3-issues-15-through-21",
        &artifacts,
        summary_md,
    )
}

fn publish_batch4_suite(path: &Path) -> Result<String, String> {
    let r22 = run_tokio_scheduling_suite()?;
    let r23 = run_saga_recovery_suite()?;
    let r24 = run_rlm_offloading_suite()?;
    let r25 = run_macos_vmm_parity_suite()?;
    let r26 = run_slime_nntp_catchup_suite()?;
    let r27 = run_renews_sqlite_gc_suite()?;
    let r28 = run_rivet_worker_loss_suite()?;

    let artifacts: Vec<(&str, String)> = vec![
        (
            "issue22-tokio-scheduling.json",
            r22.to_json().to_pretty_string(),
        ),
        ("issue22-tokio-scheduling.md", r22.to_markdown()),
        (
            "issue23-saga-recovery.json",
            r23.to_json().to_pretty_string(),
        ),
        ("issue23-saga-recovery.md", r23.to_markdown()),
        (
            "issue24-rlm-offloading.json",
            r24.to_json().to_pretty_string(),
        ),
        ("issue24-rlm-offloading.md", r24.to_markdown()),
        (
            "issue25-macos-vmm-parity.json",
            r25.to_json().to_pretty_string(),
        ),
        ("issue25-macos-vmm-parity.md", r25.to_markdown()),
        (
            "issue26-slime-nntp-catchup.json",
            r26.to_json().to_pretty_string(),
        ),
        ("issue26-slime-nntp-catchup.md", r26.to_markdown()),
        (
            "issue27-renews-sqlite-gc.json",
            r27.to_json().to_pretty_string(),
        ),
        ("issue27-renews-sqlite-gc.md", r27.to_markdown()),
        (
            "issue28-rivet-worker-loss.json",
            r28.to_json().to_pretty_string(),
        ),
        ("issue28-rivet-worker-loss.md", r28.to_markdown()),
    ];

    let summary_md = String::from(
        "# Systems Lab Batch 4 (`#22`–`#28`) Bounded Contract Evidence\n\n\
         All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = \"forbid\"`).\n\n\
         - **Local execution class**: `bounded_contract_harness` / `synthetic_ticks` / `replayed_observations`\n\
         - **External live runtimes**: `unavailable_external_runtime` (live Linux/NixOS Tokio multi-thread runtime, live Steno crate & OS process crashes, live isolated `alexzhang13/rlm` & model service, named Apple silicon host + Hoy VMM + licensed macOS guest image + Metal `llama.cpp`, live `renews` / `iroh-news` QUIC/gossip binaries & SQLite files, and live local Rivet engine + Node worker processes are not attached in this workspace and stay strictly separate from contract evidence)\n\
         - **Wall-clock throughput & physical latency**: `unsupported` (logical ticks and synthetic storage models never convert to `tasks/second`, milliseconds, physical SQLite sizes, GPU tok/s, power-loss durability, or production promotion)\n\
         - **Authority**: A valid evidence bundle grants no execution, reservation, deletion, promotion, or release authority.\n\n\
         ## Retained artifacts\n\n\
         | Issue | JSON artifact | Markdown summary | Scope |\n\
         | --- | --- | --- | --- |\n\
         | `#22` | `issue22-tokio-scheduling.json` | `issue22-tokio-scheduling.md` | Four-cell Tokio LIFO & eager driver-handoff comparison (`oxide-tokio-rt` `8469d0e7` reference), unavailable-treatment preservation, independent oracle & no-drop-win guard, blocking negative control, observer-off/on (`#19`), repeated seeds |\n\
         | `#23` | `issue23-saga-recovery.json` | `issue23-saga-recovery.md` | Finite `allocate -> attach -> publish` scratch fixture comparing explicit state machine vs pinned Steno (`9c9f511d`), independent resource observer, separated log-prefix replay vs retained-store restart, fencing, version mismatch, irreversible publication, 3 negative controls |\n\
         | `#24` | `issue24-rlm-offloading.json` | `issue24-rlm-offloading.md` | Matched-budget RLM context offloading & programmatic subcalls vs appended context & single-child forward control over frozen short/medium/long corpus, immutable checker, subcall DAG & missing-usage `Unknown`, 7 adversarial controls, `UnsupportedCohort` live gate |\n\
         | `#25` | `issue25-macos-vmm-parity.json` | `issue25-macos-vmm-parity.md` | Default-off Hoy vs Apple `Virtualization.framework` protocol & capability-gate validator (`ProtocolDocumentOnlyUnavailableHost` on Linux), author-claim non-target guard, default-off guest-GPU probe refusing silent CPU fallback, failure-retaining dry-run reducer |\n\
         | `#26` | `issue26-slime-nntp-catchup.json` | `issue26-slime-nntp-catchup.md` | Isolated `bots.general`/`bots.announce` NNTP catch-up (`GROUP`->`OVER`->`ARTICLE`) vs live watch (`brittonr/renews` `0b147817`/`2c56f361`), `References` threading fidelity, planted-instruction probes (follow = hard failure), `fabric-lab#8` boundary, `iroh-gossip` `0.101` vs `0.103.0` companion |\n\
         | `#27` | `issue27-renews-sqlite-gc.json` | `issue27-renews-sqlite-gc.md` | Local-fixture-only chatty-bot `renews` (`0b147817`) SQLite growth, leftover `overview` rows, expired message-ID re-injection (`CHECK`/`IHAVE`/`POST`) pre-fix vs post-fix (`renews#2`), production-target guard, local `OVER + ARTICLE` vs gossip notify + pull |\n\
         | `#28` | `issue28-rivet-worker-loss.json` | `issue28-rivet-worker-loss.md` | Default-off local 1-engine 2-worker worker-loss recovery on pinned `@rivet-dev/pi` `0.5.6`, `rivetkit` `3.1.1`, `Pi Durable` `1.5.2`: no-heartbeat (`none` & `crash_policy: \"restart\"`) vs scheduled heartbeat, atomic vs split-commit negative control, missing-engine `Unsupported` gate |\n",
    );

    publish_batch_suite(
        path,
        "systems-lab.batch4-evidence.v1",
        "batch4-issues-22-through-28",
        &artifacts,
        summary_md,
    )
}

fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch <= '\u{1f}' => {
                write!(out, "\\u{:04x}", ch as u32).expect("String write");
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn optional(value: Option<u64>) -> String {
    value.map_or_else(|| "null".into(), |number| number.to_string())
}

fn input_json(scenario: &Scenario) -> String {
    let tasks: Vec<_> = scenario
        .tasks
        .iter()
        .map(|task| {
            format!(
                "{{\"id\":{},\"campaign\":{},\"arrival_tick\":{},\"service_ticks\":{}}}",
                quoted(&task.id),
                quoted(&task.campaign),
                task.arrival_tick,
                task.service_ticks
            )
        })
        .collect();
    format!("{{\"schema\":\"systems-lab.inputs.v1\",\"scenario_id\":{},\"worker_slots\":{},\"service_slots\":{},\"queue_capacity\":{},\"retry_delay_ticks\":{},\"max_attempts\":{},\"horizon_ticks\":{},\"tasks\":[{}]}}\n",
        quoted(&scenario.id), scenario.worker_slots, scenario.service_slots, scenario.queue_capacity,
        scenario.retry_delay_ticks, scenario.max_attempts, scenario.horizon_ticks, tasks.join(",\n"))
}

fn population_json(p: &Population) -> String {
    format!("{{\"planned\":{},\"completed\":{},\"failed\":{},\"unfinished\":{},\"unfinished_pending\":{},\"unfinished_queued\":{},\"unfinished_running\":{},\"attempts\":{},\"rejections\":{},\"admitted\":{},\"admission_wait_sum_ticks\":{},\"started\":{},\"queue_wait_sum_ticks\":{},\"latency_sum_ticks\":{},\"first_completion_tick\":{},\"last_completion_tick\":{}}}",
        p.planned, p.completed, p.failed, p.unfinished, p.unfinished_pending, p.unfinished_queued, p.unfinished_running, p.attempts, p.rejections,
        p.admitted, p.admission_wait_sum_ticks, p.started, p.queue_wait_sum_ticks, p.latency_sum_ticks,
        optional(p.first_completion_tick), optional(p.last_completion_tick))
}

fn report_json(scenario: &Scenario, results: &[ArmResult]) -> String {
    let arms: Vec<_> = results.iter().map(|arm| {
        let campaigns: Vec<_> = arm.campaigns.iter().map(|campaign| format!(
            "{{\"campaign\":{},\"population\":{}}}", quoted(&campaign.campaign), population_json(&campaign.population)
        )).collect();
        let tasks: Vec<_> = arm.tasks.iter().map(|result| format!(
            "{{\"id\":{},\"campaign\":{},\"arrival_tick\":{},\"service_ticks\":{},\"status\":{},\"attempts\":{},\"rejections\":{},\"admitted_tick\":{},\"started_tick\":{},\"completed_tick\":{},\"admission_wait_ticks\":{},\"service_queue_wait_ticks\":{},\"latency_ticks\":{}}}",
            quoted(&result.task.id), quoted(&result.task.campaign), result.task.arrival_tick,
            result.task.service_ticks, quoted(result.status.name()), result.attempts, result.rejections,
            optional(result.admitted_tick), optional(result.started_tick), optional(result.completed_tick),
            optional(result.admission_wait()), optional(result.service_queue_wait()), optional(result.latency())
        )).collect();
        format!("{{\"policy\":{},\"observation_end_tick\":{},\"makespan_ticks\":{},\"peak_occupied_workers\":{},\"peak_in_service\":{},\"peak_queued\":{},\"population\":{},\"campaigns\":[{}],\"tasks\":[{}]}}",
            quoted(arm.policy.name()), arm.observation_end_tick, optional(arm.makespan_ticks),
            arm.peak_occupied_workers, arm.peak_in_service, arm.peak_queued,
            population_json(&arm.population), campaigns.join(",\n"), tasks.join(",\n"))
    }).collect();
    format!("{{\"schema\":\"systems-lab.report.v1\",\"scenario_id\":{},\"package_version\":{},\"source_revision\":null,\"source_revision_status\":\"not_recorded\",\"measurement_scope\":\"deterministic simulated logical ticks; no physical or task-output-quality measurement\",\"capacity_observation\":\"exact current modeled state\",\"arms\":[{}]}}\n",
        quoted(&scenario.id), quoted(env!("CARGO_PKG_VERSION")), arms.join(",\n"))
}

fn ratio(sum: u64, count: usize) -> String {
    if count == 0 {
        "n/a (0 eligible)".into()
    } else {
        format!("{sum}/{count}")
    }
}

fn summary_markdown(results: &[ArmResult]) -> String {
    let mut text = String::from("# Systems Lab synthetic shared-serving report\n\nAll durations are logical ticks in an authored deterministic development model.\n\n| Policy | Completed/planned | Failed | Unfinished | Attempts | Rejections | Makespan (ticks) |\n| --- | --- | --- | --- | --- | --- | --- |\n");
    for arm in results {
        writeln!(
            text,
            "| {} | {}/{} | {} | {} | {} | {} | {} |",
            arm.policy.name(),
            arm.population.completed,
            arm.population.planned,
            arm.population.failed,
            arm.population.unfinished,
            arm.population.attempts,
            arm.population.rejections,
            arm.makespan_ticks
                .map_or_else(|| "undefined (not all completed)".into(), |n| n.to_string())
        )
        .expect("String write");
    }
    text.push_str("\n## Campaign observations\n\nMean fields are exact sum/count fractions, not percentages.\n\n| Policy | Campaign | Completed/planned | Mean admission wait | Mean service queue wait | Mean completion latency | First completion | Last completion |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for arm in results {
        for campaign in &arm.campaigns {
            let p = &campaign.population;
            writeln!(
                text,
                "| {} | {} | {}/{} | {} | {} | {} | {} | {} |",
                arm.policy.name(),
                campaign.campaign,
                p.completed,
                p.planned,
                ratio(p.admission_wait_sum_ticks, p.admitted),
                ratio(p.queue_wait_sum_ticks, p.started),
                ratio(p.latency_sum_ticks, p.completed),
                optional(p.first_completion_tick),
                optional(p.last_completion_tick)
            )
            .expect("String write");
        }
    }
    text.push_str("\nAdmission wait is measured only for admitted tasks; service queue wait only for started tasks; completion latency only for completed tasks. Failed/unfinished tasks stay in the population and raw rows. Makespan is defined only when every planned task completes, from origin tick zero. A completion at the horizon is counted; no new request is dispatched at the horizon.\n\nCapacity-aware policies use exact current modeled capacity. Admission rejection is instantaneous in this model, releases the worker immediately, and costs one recorded attempt; retries wait at least the configured delay. This does not measure real backpressure, CPU cost, stale telemetry, or serving overhead. The fixed arm can issue several instantaneous rejected attempts within one tick.\n\nCompletion means a simulated service duration elapsed. It is not independent validation of a useful task output. No Kiln, Lattice, Molten, model server, GPU, or fault runner was executed. These observations do not rank production schedulers or establish general fairness or physical throughput. Round-robin rotates campaign task admissions; it does not equalize service time.\n\n`inputs.json` retains the complete common scenario; `results.json` retains every task and campaign. Suite/package labels are not content hashes; source revision is explicitly unrecorded. Presence of the empty `COMPLETE` marker means the artifact set was published, not that every task completed or produced correct output.\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialization_handles_control_characters_and_unicode() {
        assert_eq!(quoted("\"\\\n\u{0000}é"), "\"\\\"\\\\\\n\\u0000é\"");
        assert_eq!(optional(None), "null");
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        for arguments in [
            vec!["benchmark", "--out", "x", "extra"],
            vec!["benchmark", "--out", "--bad"],
            vec!["unknown-cmd", "--out", "x"],
        ] {
            assert!(parse(&arguments.into_iter().map(String::from).collect::<Vec<_>>()).is_err());
        }
    }
}
