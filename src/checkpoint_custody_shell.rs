#![forbid(unsafe_code)]

//! Imperative shell adapter for live Dual-Spark checkpoint custody scanning, snapshot I/O,
//! zero-copy shard sync planning, and sealed fail-closed bundle publication.
//!
//! Pure policy and audit logic lives in `checkpoint_custody`; this shell handles only
//! filesystem metadata acquisition, streaming SHA-256 hashing, `/proc` inspection, and
//! deterministic artifact writing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write as IoWrite};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use crate::checkpoint_custody::{
    audit_checkpoint_custody, decide_health_probe, plan_zero_copy_shard_sync, AuditVerdict,
    CheckpointCustodyReport, CheckpointEntry, CheckpointSnapshot, EntryKind, HardlinkAuditPolicy,
    HealthProbeDecision, HealthProbePhase, HealthProbePolicy, InodeIdentity, ObservedTargetState,
    ProtectedHardlinksMode, ShardSyncBudget, ShardSyncPlan, MAX_CHECKPOINT_ENTRIES,
};
use crate::json::{parse_json, JsonValue};
use crate::latent_wire_custody::scan_custody_text;
use crate::sha256::{sha256_hex, Sha256Hasher};

const HASH_CHUNK_BYTES: usize = 65_536;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CLONE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashMode {
    /// Stream-hash every regular file via SHA-256 (strongest parent immutability guarantee).
    Full,
    /// Hash manifest/index/JSON files via SHA-256; record shard metadata without hashing multi-GiB shards.
    ManifestsOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedHardlinksFlag {
    Auto,
    Enforced,
    Disabled,
}

impl ProtectedHardlinksFlag {
    pub fn resolve(self) -> ProtectedHardlinksMode {
        match self {
            Self::Enforced => ProtectedHardlinksMode::Enforced,
            Self::Disabled => ProtectedHardlinksMode::Disabled,
            Self::Auto => detect_linux_protected_hardlinks(),
        }
    }
}

/// Inspect `/proc/sys/fs/protected_hardlinks`; fail-closed to `Enforced` if unreadable.
pub fn detect_linux_protected_hardlinks() -> ProtectedHardlinksMode {
    match fs::read_to_string("/proc/sys/fs/protected_hardlinks") {
        Ok(raw) if raw.trim() == "0" => ProtectedHardlinksMode::Disabled,
        Ok(_) | Err(_) => ProtectedHardlinksMode::Enforced,
    }
}

/// Read current process effective UID from `/proc/self/status` without `unsafe`.
pub fn detect_current_uid() -> Result<u32, String> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("unable to read process UID (pass --caller-uid explicitly): {e}"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let real_uid = parts.next();
            let eff_uid = parts.next().or(real_uid);
            if let Some(raw_uid) = eff_uid {
                return raw_uid
                    .parse::<u32>()
                    .map_err(|e| format!("invalid UID `{raw_uid}` in /proc/self/status: {e}"));
            }
        }
    }
    Err("Uid line absent in /proc/self/status (pass --caller-uid explicitly)".to_string())
}

fn stream_sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("cannot open file for SHA-256 hashing: {e}"))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read error while hashing file: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

fn should_hash_entry(rel_path: &str, hash_mode: HashMode) -> bool {
    match hash_mode {
        HashMode::Full => true,
        HashMode::ManifestsOnly => !rel_path.ends_with(".safetensors"),
    }
}

fn symlink_target_escapes_root(root: &Path, entry_path: &Path, target: &Path) -> bool {
    if target.is_absolute() {
        return !target.starts_with(root);
    }
    let parent = entry_path.parent().unwrap_or(root);
    let rel_parent = parent.strip_prefix(root).unwrap_or(Path::new(""));
    let mut depth: isize = 0;
    for comp in rel_parent.components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => depth -= 1,
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    for comp in target.components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

#[cfg(unix)]
fn extract_unix_meta(meta: &fs::Metadata) -> (u32, u32, u32, InodeIdentity, u64) {
    (
        meta.mode() & 0o7777,
        meta.uid(),
        meta.gid(),
        InodeIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        meta.nlink(),
    )
}

#[cfg(not(unix))]
fn extract_unix_meta(_meta: &fs::Metadata) -> (u32, u32, u32, InodeIdentity, u64) {
    (0o644, 0, 0, InodeIdentity { dev: 0, ino: 0 }, 1)
}

/// Deterministically scan a live checkpoint directory without following symlinks.
pub fn scan_checkpoint_dir(
    dir: &Path,
    label: &str,
    hash_mode: HashMode,
) -> Result<CheckpointSnapshot, String> {
    let root_meta =
        fs::symlink_metadata(dir).map_err(|e| format!("cannot stat checkpoint dir: {e}"))?;
    if root_meta.file_type().is_symlink() {
        return Err("checkpoint root directory itself must not be a symlink".to_string());
    }
    if !root_meta.is_dir() {
        return Err("checkpoint path must be a directory".to_string());
    }
    let (root_mode, root_uid, _, _, _) = extract_unix_meta(&root_meta);

    let mut entries = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(dir.to_path_buf(), String::new())];

    while let Some((current_dir, prefix)) = stack.pop() {
        let read_dir = fs::read_dir(&current_dir)
            .map_err(|e| format!("cannot read checkpoint directory: {e}"))?;
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for item in read_dir {
            let entry = item.map_err(|e| format!("directory entry read error: {e}"))?;
            let name_os = entry.file_name();
            let name = name_os
                .to_str()
                .ok_or_else(|| "non-UTF-8 filename encountered in checkpoint dir".to_string())?
                .to_string();
            children.push((name, entry.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in children {
            if entries.len() >= MAX_CHECKPOINT_ENTRIES {
                return Err(format!(
                    "checkpoint entry count exceeded bounded cap {MAX_CHECKPOINT_ENTRIES}"
                ));
            }
            let rel_path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot lstat `{rel_path}`: {e}"))?;
            let ft = meta.file_type();
            let (mode, uid, gid, inode, nlink) = extract_unix_meta(&meta);

            if ft.is_symlink() {
                let target = fs::read_link(&path).unwrap_or_else(|_| PathBuf::from(".."));
                let escapes = symlink_target_escapes_root(dir, &path, &target);
                entries.push(CheckpointEntry {
                    rel_path,
                    kind: EntryKind::Symlink,
                    size_bytes: meta.len(),
                    mode,
                    uid,
                    gid,
                    inode,
                    nlink,
                    sha256: None,
                    symlink_escape_detected: escapes,
                });
            } else if ft.is_dir() {
                stack.push((path, rel_path.clone()));
                entries.push(CheckpointEntry {
                    rel_path,
                    kind: EntryKind::Directory,
                    size_bytes: 0,
                    mode,
                    uid,
                    gid,
                    inode,
                    nlink,
                    sha256: None,
                    symlink_escape_detected: false,
                });
            } else if ft.is_file() {
                let sha256 = if should_hash_entry(&rel_path, hash_mode) {
                    // If file is unreadable (e.g. 0600 owned by another user), leave sha256 None
                    // so the permission auditor still inspects and reports the exact 0600 violation.
                    stream_sha256_file(&path).ok()
                } else {
                    None
                };
                entries.push(CheckpointEntry {
                    rel_path,
                    kind: EntryKind::RegularFile,
                    size_bytes: meta.len(),
                    mode,
                    uid,
                    gid,
                    inode,
                    nlink,
                    sha256,
                    symlink_escape_detected: false,
                });
            } else {
                entries.push(CheckpointEntry {
                    rel_path,
                    kind: EntryKind::Other,
                    size_bytes: 0,
                    mode,
                    uid,
                    gid,
                    inode,
                    nlink,
                    sha256: None,
                    symlink_escape_detected: false,
                });
            }
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(CheckpointSnapshot {
        label: label.to_string(),
        root_uid,
        root_mode,
        entries,
    })
}

/// Read a previously captured `snapshot.json` file (bounded size) and verify its manifest digest.
pub fn load_snapshot_json(path: &Path) -> Result<CheckpointSnapshot, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot stat snapshot file: {e}"))?;
    if meta.len() > MAX_SNAPSHOT_FILE_BYTES {
        return Err(format!(
            "snapshot file exceeds bounded limit {MAX_SNAPSHOT_FILE_BYTES} bytes"
        ));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("cannot read snapshot file: {e}"))?;
    let parsed = parse_json(&raw).map_err(|e| format!("invalid snapshot JSON: {e}"))?;
    CheckpointSnapshot::from_json(&parsed).map_err(|e| e.message())
}

/// Extract string array values for `"edited_shards"` or `"rewritten_shards"` from a
/// `clone_manifest.json` file (tolerating floating-point metrics in unrelated sibling fields).
pub fn load_declared_edited_shards(manifest_path: &Path) -> Result<BTreeSet<String>, String> {
    let meta =
        fs::metadata(manifest_path).map_err(|e| format!("cannot stat clone manifest: {e}"))?;
    if meta.len() > MAX_CLONE_MANIFEST_BYTES {
        return Err(format!(
            "clone manifest exceeds bounded limit {MAX_CLONE_MANIFEST_BYTES} bytes"
        ));
    }
    let raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("cannot read clone manifest: {e}"))?;

    for key in ["edited_shards", "rewritten_shards"] {
        if let Some(items) = extract_json_string_array_key(&raw, key)? {
            if !items.is_empty() {
                return Ok(items.into_iter().collect());
            }
        }
    }
    Ok(BTreeSet::new())
}

fn extract_json_string_array_key(raw: &str, key: &str) -> Result<Option<Vec<String>>, String> {
    let needle = format!("\"{key}\"");
    let Some(pos) = raw.find(&needle) else {
        return Ok(None);
    };
    let rest = &raw[pos + needle.len()..];
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return Ok(None);
    };
    let rest = rest.trim_start();
    if !rest.starts_with('[') {
        return Ok(None);
    }
    let bytes = rest.as_bytes();
    let mut i = 1usize;
    let mut items = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\n' | b'\r' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(format!("unterminated array for `{key}` in clone manifest"));
        }
        if bytes[i] == b']' {
            return Ok(Some(items));
        }
        if bytes[i] != b'"' {
            return Err(format!("expected string element in `{key}` array"));
        }
        i += 1;
        let mut s = String::new();
        let mut closed = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                i += 1;
                closed = true;
                break;
            }
            if b == b'\\' {
                i += 1;
                if i >= bytes.len() {
                    return Err("unterminated escape in clone manifest string".to_string());
                }
                let esc = bytes[i];
                i += 1;
                match esc {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'/' => s.push('/'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    _ => return Err("unsupported escape in clone manifest string".to_string()),
                }
            } else {
                s.push(b as char);
                i += 1;
            }
        }
        if !closed {
            return Err("unterminated string in clone manifest".to_string());
        }
        items.push(s);
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\n' | b'\r' | b'\t') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b',' {
            i += 1;
        } else if i < bytes.len() && bytes[i] == b']' {
            return Ok(Some(items));
        } else {
            return Err(format!("expected ',' or ']' in `{key}` array"));
        }
    }
    Err(format!("unterminated array for `{key}` in clone manifest"))
}

pub fn write_new_file(target: &Path, bytes: &[u8], dir: &Path) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(|error| format!("incomplete output at {}: {error}", dir.display()))?;
    file.write_all(bytes)
        .map_err(|error| format!("incomplete output at {}: {error}", dir.display()))?;
    Ok(())
}

/// Publish a SHA-256-sealed bundle, writing `COMPLETE` ONLY when `write_complete == true`.
pub fn publish_sealed_custody_bundle(
    out_dir: &Path,
    experiment_id: &str,
    evidence_class: &str,
    artifacts: &[(&str, String)],
    write_complete: bool,
) -> Result<(), String> {
    let mut digests = BTreeMap::new();
    for (name, content) in artifacts {
        scan_custody_text(name, content)?;
        digests.insert(
            (*name).to_string(),
            JsonValue::str(sha256_hex(content.as_bytes())),
        );
    }

    let manifest_json = JsonValue::object([
        ("schema", JsonValue::str("systems-lab.evidence-bundle.v1")),
        ("experiment_id", JsonValue::str(experiment_id)),
        ("package_version", JsonValue::str(env!("CARGO_PKG_VERSION"))),
        ("evidence_class", JsonValue::str(evidence_class)),
        ("complete_published", JsonValue::Bool(write_complete)),
        (
            "authority_disclaimer",
            JsonValue::str(
                "A valid custody bundle records deterministic verification facts; it does not override owner admission or promotion gates.",
            ),
        ),
        ("artifact_sha256", JsonValue::Object(digests)),
        (
            "complete_marker_sha256",
            JsonValue::opt_str(write_complete.then_some(sha256_hex(b"")).as_deref()),
        ),
    ])
    .to_pretty_string();
    scan_custody_text("manifest.json", &manifest_json)?;

    fs::create_dir(out_dir).map_err(|error| {
        format!(
            "cannot create new output directory {}: {error}",
            out_dir.display()
        )
    })?;
    for (name, content) in artifacts {
        write_new_file(&out_dir.join(name), content.as_bytes(), out_dir)?;
    }
    write_new_file(
        &out_dir.join("manifest.json"),
        manifest_json.as_bytes(),
        out_dir,
    )?;
    if write_complete {
        write_new_file(&out_dir.join("COMPLETE"), b"", out_dir)?;
    }
    Ok(())
}

/// Arguments for `systems-lab snapshot-checkpoint`.
#[derive(Clone, Debug)]
pub struct SnapshotCommandConfig {
    pub dir: PathBuf,
    pub label: String,
    pub hash_mode: HashMode,
    pub out: PathBuf,
}

pub fn execute_snapshot_checkpoint(cfg: &SnapshotCommandConfig) -> Result<String, String> {
    let snapshot = scan_checkpoint_dir(&cfg.dir, &cfg.label, cfg.hash_mode)?;
    let snapshot_json = snapshot
        .to_json()
        .map_err(|e| e.message())?
        .to_pretty_string();
    let manifest_sha = snapshot
        .canonical_manifest_sha256()
        .map_err(|e| e.message())?;
    let summary_md = format!(
        "# Checkpoint Snapshot (`{}`)\n\n- **Label**: `{}`\n- **Entries**: `{}`\n- **Manifest SHA-256**: `{}`\n",
        cfg.label,
        cfg.label,
        snapshot.entries.len(),
        manifest_sha
    );
    publish_sealed_custody_bundle(
        &cfg.out,
        "snapshot-checkpoint",
        "live_measurement",
        &[
            ("snapshot.json", snapshot_json),
            ("summary.md", summary_md.clone()),
        ],
        true,
    )?;
    Ok(summary_md)
}

/// Arguments for `systems-lab audit-checkpoint-custody`.
#[derive(Clone, Debug)]
pub struct AuditCommandConfig {
    pub base_dir: PathBuf,
    pub clone_dir: PathBuf,
    pub base_label: String,
    pub clone_label: String,
    pub parent_before_manifest: Option<PathBuf>,
    pub parent_after_dir: Option<PathBuf>,
    pub clone_manifest_override: Option<PathBuf>,
    pub caller_uid: Option<u32>,
    pub protected_hardlinks: ProtectedHardlinksFlag,
    pub hash_mode: HashMode,
    pub required_clone_files: Vec<String>,
    pub max_transfer_bytes: u64,
    pub link_bandwidth_mbps: u64,
    pub transfer_timeout_secs: u64,
    pub health_policy: HealthProbePolicy,
    pub out: PathBuf,
}

pub struct AuditExecutionOutcome {
    pub verdict: AuditVerdict,
    pub summary_md: String,
    pub custody_report: CheckpointCustodyReport,
    pub sync_plan: ShardSyncPlan,
}

pub fn execute_audit_checkpoint_custody(
    cfg: &AuditCommandConfig,
) -> Result<AuditExecutionOutcome, String> {
    let caller_uid = match cfg.caller_uid {
        Some(uid) => uid,
        None => detect_current_uid()?,
    };
    let protected_mode = cfg.protected_hardlinks.resolve();

    let base_snap = scan_checkpoint_dir(&cfg.base_dir, &cfg.base_label, cfg.hash_mode)?;
    let clone_snap = scan_checkpoint_dir(&cfg.clone_dir, &cfg.clone_label, cfg.hash_mode)?;

    let parent_before_snap = match &cfg.parent_before_manifest {
        Some(path) => Some(load_snapshot_json(path)?),
        None => None,
    };
    let parent_after_snap = match &cfg.parent_after_dir {
        Some(dir) => Some(scan_checkpoint_dir(dir, "parent-after", cfg.hash_mode)?),
        None => {
            if parent_before_snap.is_some() {
                Some(base_snap.clone())
            } else {
                None
            }
        }
    };

    let manifest_path = cfg
        .clone_manifest_override
        .clone()
        .unwrap_or_else(|| cfg.clone_dir.join("clone_manifest.json"));
    let declared_edited_shards = if manifest_path.is_file() {
        load_declared_edited_shards(&manifest_path).unwrap_or_default()
    } else {
        BTreeSet::new()
    };

    let policy = HardlinkAuditPolicy {
        caller_uid,
        protected_hardlinks: protected_mode,
        require_world_readable_clone: true,
        require_untouched_shard_hardlinks: true,
        reject_symlinks: true,
        required_clone_files: cfg.required_clone_files.clone(),
        declared_edited_shards: declared_edited_shards.clone(),
    };

    let custody_report = audit_checkpoint_custody(
        &policy,
        &base_snap,
        parent_before_snap.as_ref(),
        parent_after_snap.as_ref(),
        &clone_snap,
    )
    .map_err(|e| e.message())?;

    let sync_budget = ShardSyncBudget::new(
        caller_uid,
        protected_mode,
        cfg.max_transfer_bytes,
        cfg.link_bandwidth_mbps,
        cfg.transfer_timeout_secs,
    )
    .map_err(|e| e.message())?;

    let sync_plan = plan_zero_copy_shard_sync(
        &base_snap,
        &clone_snap,
        &declared_edited_shards,
        &sync_budget,
    )
    .map_err(|e| e.message())?;

    let overall_verdict = if custody_report.verdict.is_pass() && sync_plan.verdict.is_pass() {
        AuditVerdict::Pass
    } else {
        AuditVerdict::FailClosed
    };

    let combined_json = JsonValue::object([
        (
            "schema",
            JsonValue::str("systems-lab.dual-spark-custody-audit.v1"),
        ),
        ("verdict", JsonValue::str(overall_verdict.as_str())),
        ("passed", JsonValue::Bool(overall_verdict.is_pass())),
        ("custody_audit", custody_report.to_json()),
        ("shard_sync_plan", sync_plan.to_json()),
        ("health_probe_contract", cfg.health_policy.to_json()),
    ])
    .to_pretty_string();

    let mut summary_md = String::new();
    summary_md.push_str("# Dual-Spark Checkpoint Custody & Zero-Copy Sync Audit\n\n");
    summary_md.push_str(&format!("- **Verdict**: `{}`\n", overall_verdict.as_str()));
    summary_md.push_str(&format!("- **Caller UID**: `{caller_uid}`\n"));
    summary_md.push_str(&format!(
        "- **Protected Hardlinks**: `{}`\n",
        protected_mode.as_str()
    ));
    summary_md.push_str(&format!(
        "- **Base Manifest SHA-256**: `{}`\n",
        custody_report.base_manifest_sha256
    ));
    summary_md.push_str(&format!(
        "- **Clone Manifest SHA-256**: `{}`\n",
        custody_report.clone_manifest_sha256
    ));
    summary_md.push_str(&format!(
        "- **Untouched Hardlinked Shards**: `{}`\n",
        custody_report.untouched_hardlinked_shards.len()
    ));
    summary_md.push_str(&format!(
        "- **Edited Isolated Shards**: `{}`\n",
        custody_report.edited_isolated_shards.len()
    ));
    summary_md.push_str(&format!(
        "- **Zero-Copy Sync Transfer**: `{} B` of `{} B` (`{} bps` saved, est. `{}s` @ `{} Mbps`)\n",
        sync_plan.transfer_bytes,
        sync_plan.total_clone_bytes,
        sync_plan.savings_bps,
        sync_plan.estimated_wire_secs_ceil,
        sync_plan.link_bandwidth_mbps
    ));
    summary_md.push_str(&format!(
        "- **Custody Violations**: `{}`, **Sync Violations**: `{}`\n",
        custody_report.violations.len(),
        sync_plan.violations.len()
    ));

    publish_sealed_custody_bundle(
        &cfg.out,
        "audit-checkpoint-custody",
        "live_measurement",
        &[
            ("results.json", combined_json),
            ("summary.md", summary_md.clone()),
        ],
        overall_verdict.is_pass(),
    )?;

    Ok(AuditExecutionOutcome {
        verdict: overall_verdict,
        summary_md,
        custody_report,
        sync_plan,
    })
}

/// Arguments for `systems-lab plan-health-probe`.
#[derive(Clone, Debug)]
pub struct HealthProbeCommandConfig {
    pub policy: HealthProbePolicy,
    pub phase: HealthProbePhase,
    pub requested_model_label: String,
    pub elapsed_secs: u64,
    pub observed: ObservedTargetState,
    pub out: PathBuf,
}

pub struct HealthProbeExecutionOutcome {
    pub decision: HealthProbeDecision,
    pub summary_md: String,
}

pub fn execute_plan_health_probe(
    cfg: &HealthProbeCommandConfig,
) -> Result<HealthProbeExecutionOutcome, String> {
    let decision = decide_health_probe(
        &cfg.policy,
        cfg.phase,
        &cfg.requested_model_label,
        cfg.elapsed_secs,
        &cfg.observed,
    );
    let passed = !decision.is_fail_closed();
    let verdict = if passed {
        AuditVerdict::Pass
    } else {
        AuditVerdict::FailClosed
    };
    let results_json = JsonValue::object([
        ("schema", JsonValue::str("systems-lab.health-probe-plan.v1")),
        ("verdict", JsonValue::str(verdict.as_str())),
        ("passed", JsonValue::Bool(passed)),
        ("phase", JsonValue::str(cfg.phase.as_str())),
        (
            "requested_model_label",
            JsonValue::str(&cfg.requested_model_label),
        ),
        ("elapsed_secs", JsonValue::UInt(cfg.elapsed_secs)),
        ("observed_state", JsonValue::str(cfg.observed.kind_str())),
        ("policy", cfg.policy.to_json()),
        ("decision", decision.to_json()),
    ])
    .to_pretty_string();

    let summary_md = format!(
        "# Bounded Health-Probe Plan\n\n- **Verdict**: `{}`\n- **Phase**: `{}`\n- **Requested Model**: `{}`\n- **Decision**: `{}`\n- **Timeouts (connect/request/subprocess/deadline)**: `{}s / {}s / {}s / {}s`\n",
        verdict.as_str(),
        cfg.phase.as_str(),
        cfg.requested_model_label,
        decision.kind_str(),
        cfg.policy.connect_timeout_secs(),
        cfg.policy.request_timeout_secs(),
        cfg.policy.subprocess_timeout_secs(),
        cfg.policy.overall_deadline_secs(),
    );

    publish_sealed_custody_bundle(
        &cfg.out,
        "plan-health-probe",
        "bounded_contract_harness",
        &[
            ("results.json", results_json),
            ("summary.md", summary_md.clone()),
        ],
        passed,
    )?;

    Ok(HealthProbeExecutionOutcome {
        decision,
        summary_md,
    })
}
