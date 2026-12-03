#![forbid(unsafe_code)]

//! Pure deterministic Dual-Spark checkpoint custody auditor, zero-copy shard sync planner,
//! and typed bounded health-probe contract.
//!
//! Functional Core only: zero filesystem, clock, network, or environment I/O. All live
//! directory scanning and CLI artifact publication live in `checkpoint_custody_shell`.

use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::EvidenceClass;
use crate::json::JsonValue;
use crate::sha256::{is_valid_sha256_hex, sha256_hex};

pub const CHECKPOINT_CUSTODY_SCHEMA_V1: &str = "systems-lab.checkpoint-custody.v1";
pub const CHECKPOINT_SNAPSHOT_SCHEMA_V1: &str = "systems-lab.checkpoint-snapshot.v1";
pub const SHARD_SYNC_PLAN_SCHEMA_V1: &str = "systems-lab.shard-sync-plan.v1";
pub const HEALTH_PROBE_CONTRACT_SCHEMA_V1: &str = "systems-lab.health-probe-contract.v1";
pub const CHECKPOINT_CUSTODY_SUITE_SCHEMA_V1: &str = "systems-lab.checkpoint-custody-suite.v1";

/// Bounded collection ceilings (prevent unbounded memory growth).
pub const MAX_CHECKPOINT_ENTRIES: usize = 4_096;
pub const MAX_REL_PATH_BYTES: usize = 256;
pub const MAX_LABEL_BYTES: usize = 128;

/// Required POSIX permission masks (`a+r` for files, `a+rX` for directories).
pub const REQUIRED_FILE_READ_MASK: u32 = 0o444;
pub const REQUIRED_DIR_TRAVERSE_MASK: u32 = 0o555;

/// Default Dual-Spark zero-copy sync safety ceilings.
pub const DEFAULT_MAX_TRANSFER_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const DEFAULT_LINK_BANDWIDTH_MBPS: u64 = 10_000;
pub const DEFAULT_TRANSFER_TIMEOUT_SECS: u64 = 600;
pub const MAX_LINK_BANDWIDTH_MBPS: u64 = 1_000_000;
pub const MAX_TRANSFER_TIMEOUT_SECS: u64 = 3_600;

/// Bounded health-probe policy limits (seconds).
pub const MIN_CONNECT_TIMEOUT_SECS: u64 = 1;
pub const MAX_CONNECT_TIMEOUT_SECS: u64 = 30;
pub const MIN_REQUEST_TIMEOUT_SECS: u64 = 1;
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 60;
pub const MIN_SUBPROCESS_GUARD_SLACK_SECS: u64 = 1;
pub const MAX_SUBPROCESS_GUARD_SLACK_SECS: u64 = 30;
pub const MIN_POLL_INTERVAL_SECS: u64 = 1;
pub const MAX_POLL_INTERVAL_SECS: u64 = 60;
pub const MIN_OVERALL_DEADLINE_SECS: u64 = 5;
pub const MAX_OVERALL_DEADLINE_SECS: u64 = 3_600;

const _: () = {
    assert!(MAX_CHECKPOINT_ENTRIES > 0);
    assert!(MAX_REL_PATH_BYTES > 0);
    assert!(MIN_CONNECT_TIMEOUT_SECS <= MAX_CONNECT_TIMEOUT_SECS);
    assert!(MIN_REQUEST_TIMEOUT_SECS <= MAX_REQUEST_TIMEOUT_SECS);
    assert!(MIN_SUBPROCESS_GUARD_SLACK_SECS <= MAX_SUBPROCESS_GUARD_SLACK_SECS);
    assert!(MIN_POLL_INTERVAL_SECS <= MAX_POLL_INTERVAL_SECS);
    assert!(MIN_OVERALL_DEADLINE_SECS <= MAX_OVERALL_DEADLINE_SECS);
    assert!(MAX_CONNECT_TIMEOUT_SECS <= MAX_REQUEST_TIMEOUT_SECS);
    assert!(
        MAX_REQUEST_TIMEOUT_SECS + MAX_SUBPROCESS_GUARD_SLACK_SECS <= MAX_OVERALL_DEADLINE_SECS
    );
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    RegularFile,
    Directory,
    Symlink,
    Other,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegularFile => "regular_file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }

    pub fn from_str_strict(value: &str) -> Result<Self, CustodyConfigError> {
        match value {
            "regular_file" => Ok(Self::RegularFile),
            "directory" => Ok(Self::Directory),
            "symlink" => Ok(Self::Symlink),
            "other" => Ok(Self::Other),
            _ => Err(CustodyConfigError::InvalidField {
                field: "entry_kind",
                detail: format!("unrecognized entry kind `{value}`"),
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InodeIdentity {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointEntry {
    pub rel_path: String,
    pub kind: EntryKind,
    pub size_bytes: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub inode: InodeIdentity,
    pub nlink: u64,
    pub sha256: Option<String>,
    pub symlink_escape_detected: bool,
}

impl CheckpointEntry {
    pub fn is_safetensors_shard(&self) -> bool {
        self.kind == EntryKind::RegularFile && self.rel_path.ends_with(".safetensors")
    }

    pub fn is_world_readable_file(&self) -> bool {
        (self.mode & REQUIRED_FILE_READ_MASK) == REQUIRED_FILE_READ_MASK
    }

    pub fn is_world_traversable_dir(&self) -> bool {
        (self.mode & REQUIRED_DIR_TRAVERSE_MASK) == REQUIRED_DIR_TRAVERSE_MASK
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("rel_path", JsonValue::str(&self.rel_path)),
            ("kind", JsonValue::str(self.kind.as_str())),
            ("size_bytes", JsonValue::UInt(self.size_bytes)),
            (
                "mode_octal",
                JsonValue::str(format!("{:04o}", self.mode & 0o7777)),
            ),
            ("mode", JsonValue::UInt(u64::from(self.mode & 0o7777))),
            ("uid", JsonValue::UInt(u64::from(self.uid))),
            ("gid", JsonValue::UInt(u64::from(self.gid))),
            ("dev", JsonValue::UInt(self.inode.dev)),
            ("ino", JsonValue::UInt(self.inode.ino)),
            ("nlink", JsonValue::UInt(self.nlink)),
            ("sha256", JsonValue::opt_str(self.sha256.as_deref())),
            (
                "symlink_escape_detected",
                JsonValue::Bool(self.symlink_escape_detected),
            ),
        ])
    }

    pub fn from_json(value: &JsonValue) -> Result<Self, CustodyConfigError> {
        let rel_path = req_str(value, "rel_path")?.to_string();
        let kind = EntryKind::from_str_strict(req_str(value, "kind")?)?;
        let size_bytes = req_u64(value, "size_bytes")?;
        let mode_raw = req_u64(value, "mode")?;
        let mode = u32::try_from(mode_raw).map_err(|_| CustodyConfigError::InvalidField {
            field: "mode",
            detail: "mode exceeds u32".into(),
        })?;
        let uid = u32::try_from(req_u64(value, "uid")?).map_err(|_| {
            CustodyConfigError::InvalidField {
                field: "uid",
                detail: "uid exceeds u32".into(),
            }
        })?;
        let gid = u32::try_from(req_u64(value, "gid")?).map_err(|_| {
            CustodyConfigError::InvalidField {
                field: "gid",
                detail: "gid exceeds u32".into(),
            }
        })?;
        let dev = req_u64(value, "dev")?;
        let ino = req_u64(value, "ino")?;
        let nlink = req_u64(value, "nlink")?;
        let sha256 = match value.get("sha256") {
            Some(JsonValue::Null) | None => None,
            Some(JsonValue::Str(s)) => {
                if !is_valid_sha256_hex(s) {
                    return Err(CustodyConfigError::InvalidField {
                        field: "sha256",
                        detail: "sha256 must be 64 lowercase hex chars".into(),
                    });
                }
                Some(s.clone())
            }
            Some(_) => {
                return Err(CustodyConfigError::InvalidField {
                    field: "sha256",
                    detail: "sha256 must be string or null".into(),
                })
            }
        };
        let symlink_escape_detected = value
            .get("symlink_escape_detected")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        Ok(Self {
            rel_path,
            kind,
            size_bytes,
            mode: mode & 0o7777,
            uid,
            gid,
            inode: InodeIdentity { dev, ino },
            nlink,
            sha256,
            symlink_escape_detected,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSnapshot {
    pub label: String,
    pub root_uid: u32,
    pub root_mode: u32,
    pub entries: Vec<CheckpointEntry>,
}

impl CheckpointSnapshot {
    /// Compute canonical deterministic SHA-256 manifest digest over sorted entries.
    #[must_use = "canonical manifest digest result must be checked"]
    pub fn canonical_manifest_sha256(&self) -> Result<String, CustodyConfigError> {
        validate_label(&self.label)?;
        if self.entries.len() > MAX_CHECKPOINT_ENTRIES {
            return Err(CustodyConfigError::CapacityExceeded {
                field: "entries",
                limit: MAX_CHECKPOINT_ENTRIES,
                actual: self.entries.len(),
            });
        }
        let mut sorted: Vec<&CheckpointEntry> = self.entries.iter().collect();
        sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let mut canonical = String::new();
        let mut prev: Option<&str> = None;
        for entry in sorted {
            if let Some(p) = prev {
                if p == entry.rel_path {
                    return Err(CustodyConfigError::DuplicateEntry {
                        rel_path: entry.rel_path.clone(),
                    });
                }
            }
            prev = Some(&entry.rel_path);
            let digest_field = entry.sha256.as_deref().unwrap_or("-");
            canonical.push_str(&format!(
                "{}|{}|{}|{}\n",
                entry.rel_path,
                entry.kind.as_str(),
                entry.size_bytes,
                digest_field
            ));
        }
        Ok(sha256_hex(canonical.as_bytes()))
    }

    pub fn to_json(&self) -> Result<JsonValue, CustodyConfigError> {
        let manifest_sha256 = self.canonical_manifest_sha256()?;
        let mut sorted = self.entries.clone();
        sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let total_regular_bytes = sorted
            .iter()
            .filter(|e| e.kind == EntryKind::RegularFile)
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
        Ok(JsonValue::object([
            ("schema", JsonValue::str(CHECKPOINT_SNAPSHOT_SCHEMA_V1)),
            ("label", JsonValue::str(&self.label)),
            ("root_uid", JsonValue::UInt(u64::from(self.root_uid))),
            (
                "root_mode",
                JsonValue::UInt(u64::from(self.root_mode & 0o7777)),
            ),
            (
                "root_mode_octal",
                JsonValue::str(format!("{:04o}", self.root_mode & 0o7777)),
            ),
            ("entry_count", JsonValue::UInt(sorted.len() as u64)),
            ("total_regular_bytes", JsonValue::UInt(total_regular_bytes)),
            ("manifest_sha256", JsonValue::str(manifest_sha256)),
            (
                "entries",
                JsonValue::Array(sorted.iter().map(CheckpointEntry::to_json).collect()),
            ),
        ]))
    }

    pub fn from_json(value: &JsonValue) -> Result<Self, CustodyConfigError> {
        let schema = req_str(value, "schema")?;
        if schema != CHECKPOINT_SNAPSHOT_SCHEMA_V1 {
            return Err(CustodyConfigError::InvalidField {
                field: "schema",
                detail: format!("expected `{CHECKPOINT_SNAPSHOT_SCHEMA_V1}`, got `{schema}`"),
            });
        }
        let label = req_str(value, "label")?.to_string();
        validate_label(&label)?;
        let root_uid = u32::try_from(req_u64(value, "root_uid")?).map_err(|_| {
            CustodyConfigError::InvalidField {
                field: "root_uid",
                detail: "root_uid exceeds u32".into(),
            }
        })?;
        let root_mode = u32::try_from(req_u64(value, "root_mode")?).map_err(|_| {
            CustodyConfigError::InvalidField {
                field: "root_mode",
                detail: "root_mode exceeds u32".into(),
            }
        })?;
        let arr = value
            .get("entries")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| CustodyConfigError::InvalidField {
                field: "entries",
                detail: "missing array field `entries`".into(),
            })?;
        if arr.len() > MAX_CHECKPOINT_ENTRIES {
            return Err(CustodyConfigError::CapacityExceeded {
                field: "entries",
                limit: MAX_CHECKPOINT_ENTRIES,
                actual: arr.len(),
            });
        }
        let mut entries = Vec::with_capacity(arr.len());
        for item in arr {
            entries.push(CheckpointEntry::from_json(item)?);
        }
        let snapshot = Self {
            label,
            root_uid,
            root_mode: root_mode & 0o7777,
            entries,
        };
        if let Some(expected_sha) = value.get("manifest_sha256").and_then(JsonValue::as_str) {
            let actual_sha = snapshot.canonical_manifest_sha256()?;
            if expected_sha != actual_sha {
                return Err(CustodyConfigError::InvalidField {
                    field: "manifest_sha256",
                    detail: "snapshot manifest_sha256 does not match entries".into(),
                });
            }
        }
        Ok(snapshot)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedHardlinksMode {
    Disabled,
    Enforced,
}

impl ProtectedHardlinksMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enforced => "enforced",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditVerdict {
    Pass,
    FailClosed,
}

impl AuditVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::FailClosed => "FAIL_CLOSED",
        }
    }

    pub fn is_pass(self) -> bool {
        match self {
            Self::Pass => true,
            Self::FailClosed => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CustodyViolationCode {
    ParentManifestMismatch,
    ParentFileAdded,
    ParentFileRemoved,
    ParentFileModified,
    ProtectedHardlinksOwnerMismatch,
    ClonePermissionNotWorldReadable,
    CloneDirNotWorldTraversable,
    UntouchedShardInodeDiverged,
    EditedShardSharesBaseInode,
    SymlinkEscapeOrDisallowed,
    UnsafeRelativePath,
    MissingRequiredArtifact,
    EntryCapacityExceeded,
    TransferBudgetExceeded,
    TransferTimeoutExceeded,
    UnsupportedEntryKind,
}

impl CustodyViolationCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ParentManifestMismatch => "E_PARENT_IMMUTABILITY_VIOLATION",
            Self::ParentFileAdded => "E_PARENT_FILE_ADDED",
            Self::ParentFileRemoved => "E_PARENT_FILE_REMOVED",
            Self::ParentFileModified => "E_PARENT_FILE_MODIFIED",
            Self::ProtectedHardlinksOwnerMismatch => "E_PROTECTED_HARDLINKS_OWNER_MISMATCH",
            Self::ClonePermissionNotWorldReadable => "E_CLONE_NOT_WORLD_READABLE",
            Self::CloneDirNotWorldTraversable => "E_CLONE_DIR_NOT_TRAVERSABLE",
            Self::UntouchedShardInodeDiverged => "E_UNTOUCHED_SHARD_INODE_DIVERGED",
            Self::EditedShardSharesBaseInode => "E_EDITED_SHARD_SHARES_BASE_INODE",
            Self::SymlinkEscapeOrDisallowed => "E_SYMLINK_DISALLOWED",
            Self::UnsafeRelativePath => "E_UNSAFE_RELATIVE_PATH",
            Self::MissingRequiredArtifact => "E_MISSING_REQUIRED_ARTIFACT",
            Self::EntryCapacityExceeded => "E_ENTRY_CAPACITY_EXCEEDED",
            Self::TransferBudgetExceeded => "E_TRANSFER_BUDGET_EXCEEDED",
            Self::TransferTimeoutExceeded => "E_TRANSFER_TIMEOUT_EXCEEDED",
            Self::UnsupportedEntryKind => "E_UNSUPPORTED_ENTRY_KIND",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyConfigError {
    InvalidField {
        field: &'static str,
        detail: String,
    },
    CapacityExceeded {
        field: &'static str,
        limit: usize,
        actual: usize,
    },
    DuplicateEntry {
        rel_path: String,
    },
}

impl CustodyConfigError {
    pub fn message(&self) -> String {
        match self {
            Self::InvalidField { field, detail } => format!("invalid {field}: {detail}"),
            Self::CapacityExceeded {
                field,
                limit,
                actual,
            } => format!("{field} exceeded bounded capacity {limit} (got {actual})"),
            Self::DuplicateEntry { rel_path } => {
                format!("duplicate checkpoint entry `{rel_path}`")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyViolation {
    pub code: CustodyViolationCode,
    pub scope: String,
    pub rel_path: String,
    pub detail: String,
}

impl CustodyViolation {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("code", JsonValue::str(self.code.as_str())),
            ("scope", JsonValue::str(&self.scope)),
            ("rel_path", JsonValue::str(&self.rel_path)),
            ("detail", JsonValue::str(&self.detail)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardlinkAuditPolicy {
    pub caller_uid: u32,
    pub protected_hardlinks: ProtectedHardlinksMode,
    pub require_world_readable_clone: bool,
    pub require_untouched_shard_hardlinks: bool,
    pub reject_symlinks: bool,
    pub required_clone_files: Vec<String>,
    pub declared_edited_shards: BTreeSet<String>,
}

impl HardlinkAuditPolicy {
    pub fn dual_spark_default(caller_uid: u32) -> Self {
        Self {
            caller_uid,
            protected_hardlinks: ProtectedHardlinksMode::Enforced,
            require_world_readable_clone: true,
            require_untouched_shard_hardlinks: true,
            reject_symlinks: true,
            required_clone_files: vec!["model.safetensors.index.json".to_string()],
            declared_edited_shards: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointCustodyReport {
    pub verdict: AuditVerdict,
    pub base_label: String,
    pub clone_label: String,
    pub base_manifest_sha256: String,
    pub clone_manifest_sha256: String,
    pub parent_before_manifest_sha256: Option<String>,
    pub parent_after_manifest_sha256: Option<String>,
    pub parent_immutability_verified: Option<bool>,
    pub caller_uid: u32,
    pub protected_hardlinks: ProtectedHardlinksMode,
    pub untouched_hardlinked_shards: Vec<String>,
    pub edited_isolated_shards: Vec<String>,
    pub clone_regular_file_count: usize,
    pub violations: Vec<CustodyViolation>,
}

impl CheckpointCustodyReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(CHECKPOINT_CUSTODY_SCHEMA_V1)),
            ("verdict", JsonValue::str(self.verdict.as_str())),
            ("passed", JsonValue::Bool(self.verdict.is_pass())),
            ("base_label", JsonValue::str(&self.base_label)),
            ("clone_label", JsonValue::str(&self.clone_label)),
            (
                "base_manifest_sha256",
                JsonValue::str(&self.base_manifest_sha256),
            ),
            (
                "clone_manifest_sha256",
                JsonValue::str(&self.clone_manifest_sha256),
            ),
            (
                "parent_before_manifest_sha256",
                JsonValue::opt_str(self.parent_before_manifest_sha256.as_deref()),
            ),
            (
                "parent_after_manifest_sha256",
                JsonValue::opt_str(self.parent_after_manifest_sha256.as_deref()),
            ),
            (
                "parent_immutability_verified",
                match self.parent_immutability_verified {
                    Some(v) => JsonValue::Bool(v),
                    None => JsonValue::Null,
                },
            ),
            ("caller_uid", JsonValue::UInt(u64::from(self.caller_uid))),
            (
                "protected_hardlinks",
                JsonValue::str(self.protected_hardlinks.as_str()),
            ),
            (
                "untouched_hardlinked_shards",
                JsonValue::Array(
                    self.untouched_hardlinked_shards
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "edited_isolated_shards",
                JsonValue::Array(
                    self.edited_isolated_shards
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            (
                "clone_regular_file_count",
                JsonValue::UInt(self.clone_regular_file_count as u64),
            ),
            (
                "violation_count",
                JsonValue::UInt(self.violations.len() as u64),
            ),
            (
                "violations",
                JsonValue::Array(
                    self.violations
                        .iter()
                        .map(CustodyViolation::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Validate that a relative checkpoint entry path cannot traverse outside the root or inject shell tokens.
pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_REL_PATH_BYTES {
        return false;
    }
    if path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    for byte in path.bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/');
        if !allowed {
            return false;
        }
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

fn validate_label(label: &str) -> Result<(), CustodyConfigError> {
    if label.is_empty() || label.len() > MAX_LABEL_BYTES {
        return Err(CustodyConfigError::InvalidField {
            field: "label",
            detail: format!("label must be 1..={MAX_LABEL_BYTES} bytes"),
        });
    }
    if label.contains('/') || label.contains('\\') || label.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CustodyConfigError::InvalidField {
            field: "label",
            detail: "label must be a logical identifier without path separators or control chars"
                .into(),
        });
    }
    Ok(())
}

fn scan_snapshot_hygiene(
    scope: &str,
    snapshot: &CheckpointSnapshot,
    reject_symlinks: bool,
    violations: &mut Vec<CustodyViolation>,
) {
    if snapshot.entries.len() > MAX_CHECKPOINT_ENTRIES {
        violations.push(CustodyViolation {
            code: CustodyViolationCode::EntryCapacityExceeded,
            scope: scope.to_string(),
            rel_path: ".".to_string(),
            detail: format!(
                "entry count {} exceeds limit {}",
                snapshot.entries.len(),
                MAX_CHECKPOINT_ENTRIES
            ),
        });
    }
    for entry in &snapshot.entries {
        if !is_safe_relative_path(&entry.rel_path) {
            violations.push(CustodyViolation {
                code: CustodyViolationCode::UnsafeRelativePath,
                scope: scope.to_string(),
                rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                detail: "relative path contains traversal, leading slash, or unsafe characters"
                    .to_string(),
            });
        }
        match entry.kind {
            EntryKind::RegularFile | EntryKind::Directory => {}
            EntryKind::Symlink => {
                if reject_symlinks || entry.symlink_escape_detected {
                    violations.push(CustodyViolation {
                        code: CustodyViolationCode::SymlinkEscapeOrDisallowed,
                        scope: scope.to_string(),
                        rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                        detail: if entry.symlink_escape_detected {
                            "symlink target escapes checkpoint root".to_string()
                        } else {
                            "symlinks are disallowed inside custody checkpoints".to_string()
                        },
                    });
                }
            }
            EntryKind::Other => {
                violations.push(CustodyViolation {
                    code: CustodyViolationCode::UnsupportedEntryKind,
                    scope: scope.to_string(),
                    rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                    detail: "non-regular/non-directory filesystem object (fifo/socket/device) disallowed".to_string(),
                });
            }
        }
    }
}

fn sanitize_rel_path_for_report(path: &str) -> String {
    let mut out = String::with_capacity(path.len().min(MAX_REL_PATH_BYTES));
    for ch in path.chars().take(MAX_REL_PATH_BYTES) {
        if ch.is_ascii_graphic() && ch != '\\' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.starts_with('/') {
        format!("<abs:{}>", out.trim_start_matches('/').replace('/', "_"))
    } else {
        out
    }
}

fn index_by_path(snapshot: &CheckpointSnapshot) -> BTreeMap<&str, &CheckpointEntry> {
    let mut map = BTreeMap::new();
    for entry in &snapshot.entries {
        map.insert(entry.rel_path.as_str(), entry);
    }
    map
}

/// Pure-core Hardlink Custody Auditor verifying:
/// 1. Symlink escape & unsafe path rejection across all snapshots,
/// 2. Parent immutability via before/after canonical SHA-256 manifests and per-file diffs,
/// 3. `fs.protected_hardlinks=1` ownership compatibility on `base` before `cp -al`,
/// 4. World-readable (`a+rX`) clone permissions (catching `0600 root:root` manifests),
/// 5. Untouched shard inode sharing with user-owned `base` & CoW isolation for edited shards.
#[must_use = "checkpoint custody audit report must be checked"]
pub fn audit_checkpoint_custody(
    policy: &HardlinkAuditPolicy,
    base: &CheckpointSnapshot,
    parent_before: Option<&CheckpointSnapshot>,
    parent_after: Option<&CheckpointSnapshot>,
    clone: &CheckpointSnapshot,
) -> Result<CheckpointCustodyReport, CustodyConfigError> {
    let base_manifest_sha256 = base.canonical_manifest_sha256()?;
    let clone_manifest_sha256 = clone.canonical_manifest_sha256()?;

    let mut violations = Vec::new();
    scan_snapshot_hygiene("base", base, policy.reject_symlinks, &mut violations);
    scan_snapshot_hygiene("clone", clone, policy.reject_symlinks, &mut violations);

    // 1. Parent immutability before/after check.
    let (parent_before_sha, parent_after_sha, parent_immutability_verified) =
        match (parent_before, parent_after) {
            (Some(before), Some(after)) => {
                scan_snapshot_hygiene(
                    "parent_before",
                    before,
                    policy.reject_symlinks,
                    &mut violations,
                );
                scan_snapshot_hygiene(
                    "parent_after",
                    after,
                    policy.reject_symlinks,
                    &mut violations,
                );
                let b_sha = before.canonical_manifest_sha256()?;
                let a_sha = after.canonical_manifest_sha256()?;

                let b_map = index_by_path(before);
                let a_map = index_by_path(after);
                let mut immutable = b_sha == a_sha;

                for (path, b_entry) in &b_map {
                    match a_map.get(path) {
                        None => {
                            immutable = false;
                            violations.push(CustodyViolation {
                                code: CustodyViolationCode::ParentFileRemoved,
                                scope: "parent_after".to_string(),
                                rel_path: sanitize_rel_path_for_report(path),
                                detail: "parent entry disappeared after clone/edit".to_string(),
                            });
                        }
                        Some(a_entry) => {
                            if b_entry.kind != a_entry.kind
                                || b_entry.size_bytes != a_entry.size_bytes
                                || b_entry.sha256 != a_entry.sha256
                            {
                                immutable = false;
                                violations.push(CustodyViolation {
                                    code: CustodyViolationCode::ParentFileModified,
                                    scope: "parent_after".to_string(),
                                    rel_path: sanitize_rel_path_for_report(path),
                                    detail: format!(
                                        "parent mutated (size {} -> {}, sha changed={})",
                                        b_entry.size_bytes,
                                        a_entry.size_bytes,
                                        b_entry.sha256 != a_entry.sha256
                                    ),
                                });
                            }
                        }
                    }
                }
                for path in a_map.keys() {
                    if !b_map.contains_key(path) {
                        immutable = false;
                        violations.push(CustodyViolation {
                            code: CustodyViolationCode::ParentFileAdded,
                            scope: "parent_after".to_string(),
                            rel_path: sanitize_rel_path_for_report(path),
                            detail: "unexpected file appeared in immutable parent directory"
                                .to_string(),
                        });
                    }
                }
                if !immutable && b_sha != a_sha {
                    violations.push(CustodyViolation {
                        code: CustodyViolationCode::ParentManifestMismatch,
                        scope: "parent_after".to_string(),
                        rel_path: ".".to_string(),
                        detail: format!("parent manifest SHA-256 drifted ({b_sha} != {a_sha})"),
                    });
                }
                (Some(b_sha), Some(a_sha), Some(immutable))
            }
            (Some(before), None) => {
                scan_snapshot_hygiene(
                    "parent_before",
                    before,
                    policy.reject_symlinks,
                    &mut violations,
                );
                let b_sha = before.canonical_manifest_sha256()?;
                (Some(b_sha), None, None)
            }
            (None, Some(after)) => {
                scan_snapshot_hygiene(
                    "parent_after",
                    after,
                    policy.reject_symlinks,
                    &mut violations,
                );
                let a_sha = after.canonical_manifest_sha256()?;
                (None, Some(a_sha), None)
            }
            (None, None) => (None, None, None),
        };

    // 2. fs.protected_hardlinks=1 ownership pre-check on base directory files.
    match policy.protected_hardlinks {
        ProtectedHardlinksMode::Enforced => {
            let mut base_sorted: Vec<&CheckpointEntry> = base.entries.iter().collect();
            base_sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            for entry in base_sorted {
                if entry.kind == EntryKind::RegularFile && entry.uid != policy.caller_uid {
                    violations.push(CustodyViolation {
                        code: CustodyViolationCode::ProtectedHardlinksOwnerMismatch,
                        scope: "base".to_string(),
                        rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                        detail: format!(
                            "base file uid={} != caller_uid={}; Linux fs.protected_hardlinks=1 will reject cp -al with EPERM",
                            entry.uid, policy.caller_uid
                        ),
                    });
                }
            }
        }
        ProtectedHardlinksMode::Disabled => {}
    }

    // 3. World-readable (a+rX) clone permissions check (catches 0600 root:root clone manifests).
    if policy.require_world_readable_clone {
        if (clone.root_mode & REQUIRED_DIR_TRAVERSE_MASK) != REQUIRED_DIR_TRAVERSE_MASK {
            violations.push(CustodyViolation {
                code: CustodyViolationCode::CloneDirNotWorldTraversable,
                scope: "clone".to_string(),
                rel_path: ".".to_string(),
                detail: format!(
                    "clone root mode {:04o} lacks world-traversable a+rX ({:04o})",
                    clone.root_mode & 0o7777,
                    REQUIRED_DIR_TRAVERSE_MASK
                ),
            });
        }
        let mut clone_sorted: Vec<&CheckpointEntry> = clone.entries.iter().collect();
        clone_sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        for entry in clone_sorted {
            match entry.kind {
                EntryKind::RegularFile => {
                    if !entry.is_world_readable_file() {
                        violations.push(CustodyViolation {
                            code: CustodyViolationCode::ClonePermissionNotWorldReadable,
                            scope: "clone".to_string(),
                            rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                            detail: format!(
                                "clone file uid={} mode {:04o} lacks world-readable a+r ({:04o})",
                                entry.uid,
                                entry.mode & 0o7777,
                                REQUIRED_FILE_READ_MASK
                            ),
                        });
                    }
                }
                EntryKind::Directory => {
                    if !entry.is_world_traversable_dir() {
                        violations.push(CustodyViolation {
                            code: CustodyViolationCode::CloneDirNotWorldTraversable,
                            scope: "clone".to_string(),
                            rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                            detail: format!(
                                "clone dir uid={} mode {:04o} lacks world-traversable a+rX ({:04o})",
                                entry.uid,
                                entry.mode & 0o7777,
                                REQUIRED_DIR_TRAVERSE_MASK
                            ),
                        });
                    }
                }
                EntryKind::Symlink | EntryKind::Other => {}
            }
        }
    }

    // 4. Required clone artifacts check.
    let clone_map = index_by_path(clone);
    for required in &policy.required_clone_files {
        match clone_map.get(required.as_str()) {
            Some(entry) if entry.kind == EntryKind::RegularFile => {}
            _ => {
                violations.push(CustodyViolation {
                    code: CustodyViolationCode::MissingRequiredArtifact,
                    scope: "clone".to_string(),
                    rel_path: sanitize_rel_path_for_report(required),
                    detail: "required clone artifact missing or not a regular file".to_string(),
                });
            }
        }
    }

    // 5. Untouched shard inode sharing & edited shard CoW isolation.
    let base_map = index_by_path(base);
    let mut untouched_hardlinked_shards = Vec::new();
    let mut edited_isolated_shards = Vec::new();
    let mut clone_regular_file_count = 0usize;

    let mut clone_sorted: Vec<&CheckpointEntry> = clone.entries.iter().collect();
    clone_sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    for entry in clone_sorted {
        if entry.kind == EntryKind::RegularFile {
            clone_regular_file_count += 1;
        }
        if !entry.is_safetensors_shard() {
            continue;
        }
        let declared_edited = policy.declared_edited_shards.contains(&entry.rel_path);
        if let Some(base_entry) = base_map.get(entry.rel_path.as_str()) {
            let shares_inode = entry.inode == base_entry.inode;
            if declared_edited {
                if shares_inode {
                    violations.push(CustodyViolation {
                        code: CustodyViolationCode::EditedShardSharesBaseInode,
                        scope: "clone".to_string(),
                        rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                        detail: format!(
                            "declared edited shard still shares base inode ({}:{}), risking in-place base corruption",
                            entry.inode.dev, entry.inode.ino
                        ),
                    });
                } else {
                    edited_isolated_shards.push(entry.rel_path.clone());
                }
            } else if shares_inode {
                untouched_hardlinked_shards.push(entry.rel_path.clone());
            } else if policy.require_untouched_shard_hardlinks {
                let identical_content = entry.sha256.is_some() && entry.sha256 == base_entry.sha256;
                if !policy.declared_edited_shards.is_empty() || identical_content {
                    violations.push(CustodyViolation {
                        code: CustodyViolationCode::UntouchedShardInodeDiverged,
                        scope: "clone".to_string(),
                        rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                        detail: format!(
                            "untouched shard inode ({}:{}) diverged from base ({}:{}); zero-copy hardlink broken",
                            entry.inode.dev, entry.inode.ino, base_entry.inode.dev, base_entry.inode.ino
                        ),
                    });
                } else {
                    edited_isolated_shards.push(entry.rel_path.clone());
                }
            } else {
                edited_isolated_shards.push(entry.rel_path.clone());
            }
        } else {
            edited_isolated_shards.push(entry.rel_path.clone());
        }
    }

    let verdict = if violations.is_empty() {
        AuditVerdict::Pass
    } else {
        AuditVerdict::FailClosed
    };

    Ok(CheckpointCustodyReport {
        verdict,
        base_label: base.label.clone(),
        clone_label: clone.label.clone(),
        base_manifest_sha256,
        clone_manifest_sha256,
        parent_before_manifest_sha256: parent_before_sha,
        parent_after_manifest_sha256: parent_after_sha,
        parent_immutability_verified,
        caller_uid: policy.caller_uid,
        protected_hardlinks: policy.protected_hardlinks,
        untouched_hardlinked_shards,
        edited_isolated_shards,
        clone_regular_file_count,
        violations,
    })
}

// ---------------------------------------------------------------------------
// Zero-Copy Shard Sync Planner
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncFileAction {
    HardlinkFromBase,
    TransferEditedShard,
    TransferManifestOrMetadata,
}

impl SyncFileAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HardlinkFromBase => "hardlink_from_base",
            Self::TransferEditedShard => "transfer_edited_shard",
            Self::TransferManifestOrMetadata => "transfer_manifest_or_metadata",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedSyncFile {
    pub rel_path: String,
    pub size_bytes: u64,
    pub action: SyncFileAction,
}

impl PlannedSyncFile {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("rel_path", JsonValue::str(&self.rel_path)),
            ("size_bytes", JsonValue::UInt(self.size_bytes)),
            ("action", JsonValue::str(self.action.as_str())),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardSyncBudget {
    pub caller_uid: u32,
    pub protected_hardlinks: ProtectedHardlinksMode,
    pub max_transfer_bytes: u64,
    pub link_bandwidth_mbps: u64,
    pub transfer_timeout_secs: u64,
}

impl ShardSyncBudget {
    #[must_use = "shard sync budget construction must be checked"]
    pub fn new(
        caller_uid: u32,
        protected_hardlinks: ProtectedHardlinksMode,
        max_transfer_bytes: u64,
        link_bandwidth_mbps: u64,
        transfer_timeout_secs: u64,
    ) -> Result<Self, CustodyConfigError> {
        if max_transfer_bytes == 0 {
            return Err(CustodyConfigError::InvalidField {
                field: "max_transfer_bytes",
                detail: "must be >= 1 byte".into(),
            });
        }
        if link_bandwidth_mbps == 0 || link_bandwidth_mbps > MAX_LINK_BANDWIDTH_MBPS {
            return Err(CustodyConfigError::InvalidField {
                field: "link_bandwidth_mbps",
                detail: format!("must be in 1..={MAX_LINK_BANDWIDTH_MBPS}"),
            });
        }
        if transfer_timeout_secs == 0 || transfer_timeout_secs > MAX_TRANSFER_TIMEOUT_SECS {
            return Err(CustodyConfigError::InvalidField {
                field: "transfer_timeout_secs",
                detail: format!("must be in 1..={MAX_TRANSFER_TIMEOUT_SECS}"),
            });
        }
        Ok(Self {
            caller_uid,
            protected_hardlinks,
            max_transfer_bytes,
            link_bandwidth_mbps,
            transfer_timeout_secs,
        })
    }

    pub fn dual_spark_default(caller_uid: u32) -> Self {
        Self {
            caller_uid,
            protected_hardlinks: ProtectedHardlinksMode::Enforced,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            link_bandwidth_mbps: DEFAULT_LINK_BANDWIDTH_MBPS,
            transfer_timeout_secs: DEFAULT_TRANSFER_TIMEOUT_SECS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardSyncPlan {
    pub verdict: AuditVerdict,
    pub base_label: String,
    pub clone_label: String,
    pub hardlink_from_base: Vec<PlannedSyncFile>,
    pub transfer_files: Vec<PlannedSyncFile>,
    pub remove_from_dest_before_extract: Vec<String>,
    pub total_clone_bytes: u64,
    pub hardlinked_saved_bytes: u64,
    pub transfer_bytes: u64,
    pub savings_bps: u64,
    pub link_bandwidth_mbps: u64,
    pub estimated_wire_secs_ceil: u64,
    pub max_transfer_bytes: u64,
    pub transfer_timeout_secs: u64,
    pub within_transfer_budget: bool,
    pub within_timeout_budget: bool,
    pub violations: Vec<CustodyViolation>,
}

impl ShardSyncPlan {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(SHARD_SYNC_PLAN_SCHEMA_V1)),
            ("verdict", JsonValue::str(self.verdict.as_str())),
            ("passed", JsonValue::Bool(self.verdict.is_pass())),
            ("base_label", JsonValue::str(&self.base_label)),
            ("clone_label", JsonValue::str(&self.clone_label)),
            (
                "hardlink_from_base",
                JsonValue::Array(
                    self.hardlink_from_base
                        .iter()
                        .map(PlannedSyncFile::to_json)
                        .collect(),
                ),
            ),
            (
                "transfer_files",
                JsonValue::Array(
                    self.transfer_files
                        .iter()
                        .map(PlannedSyncFile::to_json)
                        .collect(),
                ),
            ),
            (
                "remove_from_dest_before_extract",
                JsonValue::Array(
                    self.remove_from_dest_before_extract
                        .iter()
                        .map(JsonValue::str)
                        .collect(),
                ),
            ),
            ("total_clone_bytes", JsonValue::UInt(self.total_clone_bytes)),
            (
                "hardlinked_saved_bytes",
                JsonValue::UInt(self.hardlinked_saved_bytes),
            ),
            ("transfer_bytes", JsonValue::UInt(self.transfer_bytes)),
            ("savings_bps", JsonValue::UInt(self.savings_bps)),
            (
                "link_bandwidth_mbps",
                JsonValue::UInt(self.link_bandwidth_mbps),
            ),
            (
                "estimated_wire_secs_ceil",
                JsonValue::UInt(self.estimated_wire_secs_ceil),
            ),
            (
                "max_transfer_bytes",
                JsonValue::UInt(self.max_transfer_bytes),
            ),
            (
                "transfer_timeout_secs",
                JsonValue::UInt(self.transfer_timeout_secs),
            ),
            (
                "within_transfer_budget",
                JsonValue::Bool(self.within_transfer_budget),
            ),
            (
                "within_timeout_budget",
                JsonValue::Bool(self.within_timeout_budget),
            ),
            (
                "violation_count",
                JsonValue::UInt(self.violations.len() as u64),
            ),
            (
                "violations",
                JsonValue::Array(
                    self.violations
                        .iter()
                        .map(CustodyViolation::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

fn is_always_transfer_manifest(rel_path: &str) -> bool {
    matches!(
        rel_path,
        "clone_manifest.json" | "train_receipt.json" | "model.safetensors.index.json"
    )
}

/// Pure-core zero-copy shard sync planner:
/// Hardlinks untouched base shards (0 wire bytes) and transfers ONLY non-hardlinked shards +
/// manifests/modified metadata, rejecting `fs.protected_hardlinks` mismatches, unreadable clone
/// files, symlink escapes, and transfer-budget / timeout overflows.
#[must_use = "shard sync plan must be checked"]
pub fn plan_zero_copy_shard_sync(
    base: &CheckpointSnapshot,
    clone: &CheckpointSnapshot,
    declared_edited_shards: &BTreeSet<String>,
    budget: &ShardSyncBudget,
) -> Result<ShardSyncPlan, CustodyConfigError> {
    validate_label(&base.label)?;
    validate_label(&clone.label)?;

    let mut violations = Vec::new();
    scan_snapshot_hygiene("base", base, true, &mut violations);
    scan_snapshot_hygiene("clone", clone, true, &mut violations);

    let base_map = index_by_path(base);
    let mut hardlink_from_base = Vec::new();
    let mut transfer_files = Vec::new();
    let mut remove_from_dest_before_extract = Vec::new();

    let mut total_clone_bytes = 0u64;
    let mut hardlinked_saved_bytes = 0u64;
    let mut transfer_bytes = 0u64;

    let mut clone_sorted: Vec<&CheckpointEntry> = clone.entries.iter().collect();
    clone_sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    for entry in clone_sorted {
        if entry.kind != EntryKind::RegularFile {
            continue;
        }
        total_clone_bytes = total_clone_bytes.saturating_add(entry.size_bytes);

        let base_match = base_map.get(entry.rel_path.as_str()).copied();
        let shares_base_inode = base_match
            .map(|b| b.kind == EntryKind::RegularFile && b.inode == entry.inode)
            .unwrap_or(false);
        let declared_edited = declared_edited_shards.contains(&entry.rel_path);
        let must_transfer =
            declared_edited || !shares_base_inode || is_always_transfer_manifest(&entry.rel_path);

        if !must_transfer {
            if let Some(base_entry) = base_match {
                if budget.protected_hardlinks == ProtectedHardlinksMode::Enforced
                    && base_entry.uid != budget.caller_uid
                {
                    violations.push(CustodyViolation {
                        code: CustodyViolationCode::ProtectedHardlinksOwnerMismatch,
                        scope: "sync_plan".to_string(),
                        rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                        detail: format!(
                            "destination base file uid={} != caller_uid={}; cannot cp -al under fs.protected_hardlinks=1",
                            base_entry.uid, budget.caller_uid
                        ),
                    });
                }
            }
            hardlinked_saved_bytes = hardlinked_saved_bytes.saturating_add(entry.size_bytes);
            hardlink_from_base.push(PlannedSyncFile {
                rel_path: entry.rel_path.clone(),
                size_bytes: entry.size_bytes,
                action: SyncFileAction::HardlinkFromBase,
            });
        } else {
            if !entry.is_world_readable_file() {
                violations.push(CustodyViolation {
                    code: CustodyViolationCode::ClonePermissionNotWorldReadable,
                    scope: "sync_plan".to_string(),
                    rel_path: sanitize_rel_path_for_report(&entry.rel_path),
                    detail: format!(
                        "source clone transfer file mode {:04o} lacks world-readable a+r",
                        entry.mode & 0o7777
                    ),
                });
            }
            let action = if entry.is_safetensors_shard() {
                SyncFileAction::TransferEditedShard
            } else {
                SyncFileAction::TransferManifestOrMetadata
            };
            transfer_bytes = transfer_bytes.saturating_add(entry.size_bytes);
            transfer_files.push(PlannedSyncFile {
                rel_path: entry.rel_path.clone(),
                size_bytes: entry.size_bytes,
                action,
            });
            if base_match.is_some() {
                remove_from_dest_before_extract.push(entry.rel_path.clone());
            }
        }
    }

    let savings_bps = if total_clone_bytes == 0 {
        0
    } else {
        let scaled = u128::from(hardlinked_saved_bytes).saturating_mul(10_000);
        let denom = u128::from(total_clone_bytes);
        let q = scaled / denom;
        u64::try_from(q).unwrap_or(10_000)
    };

    // Exact integer ceiling wire time in seconds: ceil((transfer_bytes * 8) / (bw_mbps * 1_000_000)).
    let bits_per_sec = u128::from(budget.link_bandwidth_mbps).saturating_mul(1_000_000);
    let transfer_bits = u128::from(transfer_bytes).saturating_mul(8);
    let estimated_wire_secs_ceil = if transfer_bits == 0 {
        0
    } else {
        let secs = transfer_bits.saturating_add(bits_per_sec - 1) / bits_per_sec;
        u64::try_from(secs).unwrap_or(u64::MAX)
    };

    let within_transfer_budget = transfer_bytes <= budget.max_transfer_bytes;
    if !within_transfer_budget {
        violations.push(CustodyViolation {
            code: CustodyViolationCode::TransferBudgetExceeded,
            scope: "sync_plan".to_string(),
            rel_path: ".".to_string(),
            detail: format!(
                "transfer_bytes {} exceeds budget {} (likely un-hardlinked full-model copy)",
                transfer_bytes, budget.max_transfer_bytes
            ),
        });
    }

    let within_timeout_budget = estimated_wire_secs_ceil <= budget.transfer_timeout_secs;
    if !within_timeout_budget {
        violations.push(CustodyViolation {
            code: CustodyViolationCode::TransferTimeoutExceeded,
            scope: "sync_plan".to_string(),
            rel_path: ".".to_string(),
            detail: format!(
                "estimated wire duration {}s at {} Mbps exceeds transfer timeout {}s",
                estimated_wire_secs_ceil, budget.link_bandwidth_mbps, budget.transfer_timeout_secs
            ),
        });
    }

    let verdict = if violations.is_empty() {
        AuditVerdict::Pass
    } else {
        AuditVerdict::FailClosed
    };

    Ok(ShardSyncPlan {
        verdict,
        base_label: base.label.clone(),
        clone_label: clone.label.clone(),
        hardlink_from_base,
        transfer_files,
        remove_from_dest_before_extract,
        total_clone_bytes,
        hardlinked_saved_bytes,
        transfer_bytes,
        savings_bps,
        link_bandwidth_mbps: budget.link_bandwidth_mbps,
        estimated_wire_secs_ceil,
        max_transfer_bytes: budget.max_transfer_bytes,
        transfer_timeout_secs: budget.transfer_timeout_secs,
        within_transfer_budget,
        within_timeout_budget,
        violations,
    })
}

// ---------------------------------------------------------------------------
// Typed Bounded Health-Probe Contract
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthProbePolicyError {
    ConnectTimeoutOutOfBounds {
        value: u64,
    },
    RequestTimeoutOutOfBounds {
        value: u64,
    },
    ConnectExceedsRequest {
        connect: u64,
        request: u64,
    },
    SubprocessSlackOutOfBounds {
        value: u64,
    },
    PollIntervalOutOfBounds {
        value: u64,
    },
    OverallDeadlineOutOfBounds {
        value: u64,
    },
    SubprocessTimeoutExceedsDeadline {
        subprocess_timeout: u64,
        deadline: u64,
    },
    PollIntervalExceedsDeadline {
        poll_interval: u64,
        deadline: u64,
    },
}

impl HealthProbePolicyError {
    pub fn code(self) -> &'static str {
        match self {
            Self::ConnectTimeoutOutOfBounds { .. } => "E_CONNECT_TIMEOUT_BOUNDS",
            Self::RequestTimeoutOutOfBounds { .. } => "E_REQUEST_TIMEOUT_BOUNDS",
            Self::ConnectExceedsRequest { .. } => "E_CONNECT_EXCEEDS_REQUEST",
            Self::SubprocessSlackOutOfBounds { .. } => "E_SUBPROCESS_SLACK_BOUNDS",
            Self::PollIntervalOutOfBounds { .. } => "E_POLL_INTERVAL_BOUNDS",
            Self::OverallDeadlineOutOfBounds { .. } => "E_OVERALL_DEADLINE_BOUNDS",
            Self::SubprocessTimeoutExceedsDeadline { .. } => "E_SUBPROCESS_EXCEEDS_DEADLINE",
            Self::PollIntervalExceedsDeadline { .. } => "E_POLL_EXCEEDS_DEADLINE",
        }
    }

    pub fn detail(self) -> String {
        match self {
            Self::ConnectTimeoutOutOfBounds { value } => format!(
                "connect_timeout_secs={value} outside {MIN_CONNECT_TIMEOUT_SECS}..={MAX_CONNECT_TIMEOUT_SECS}"
            ),
            Self::RequestTimeoutOutOfBounds { value } => format!(
                "request_timeout_secs={value} outside {MIN_REQUEST_TIMEOUT_SECS}..={MAX_REQUEST_TIMEOUT_SECS}"
            ),
            Self::ConnectExceedsRequest { connect, request } => {
                format!("connect_timeout_secs={connect} exceeds request_timeout_secs={request}")
            }
            Self::SubprocessSlackOutOfBounds { value } => format!(
                "subprocess_guard_slack_secs={value} outside {MIN_SUBPROCESS_GUARD_SLACK_SECS}..={MAX_SUBPROCESS_GUARD_SLACK_SECS}"
            ),
            Self::PollIntervalOutOfBounds { value } => format!(
                "poll_interval_secs={value} outside {MIN_POLL_INTERVAL_SECS}..={MAX_POLL_INTERVAL_SECS}"
            ),
            Self::OverallDeadlineOutOfBounds { value } => format!(
                "overall_deadline_secs={value} outside {MIN_OVERALL_DEADLINE_SECS}..={MAX_OVERALL_DEADLINE_SECS}"
            ),
            Self::SubprocessTimeoutExceedsDeadline {
                subprocess_timeout,
                deadline,
            } => format!(
                "subprocess_timeout_secs={subprocess_timeout} exceeds overall_deadline_secs={deadline}"
            ),
            Self::PollIntervalExceedsDeadline {
                poll_interval,
                deadline,
            } => format!(
                "poll_interval_secs={poll_interval} exceeds overall_deadline_secs={deadline}"
            ),
        }
    }
}

/// Validated bounded HTTP health-probe policy eliminating unguarded cold-start hangs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthProbePolicy {
    connect_timeout_secs: u64,
    request_timeout_secs: u64,
    subprocess_guard_slack_secs: u64,
    poll_interval_secs: u64,
    overall_deadline_secs: u64,
    reuse_hot_target: bool,
}

impl HealthProbePolicy {
    #[must_use = "health probe policy construction must be checked"]
    pub fn new(
        connect_timeout_secs: u64,
        request_timeout_secs: u64,
        subprocess_guard_slack_secs: u64,
        poll_interval_secs: u64,
        overall_deadline_secs: u64,
        reuse_hot_target: bool,
    ) -> Result<Self, HealthProbePolicyError> {
        if !(MIN_CONNECT_TIMEOUT_SECS..=MAX_CONNECT_TIMEOUT_SECS).contains(&connect_timeout_secs) {
            return Err(HealthProbePolicyError::ConnectTimeoutOutOfBounds {
                value: connect_timeout_secs,
            });
        }
        if !(MIN_REQUEST_TIMEOUT_SECS..=MAX_REQUEST_TIMEOUT_SECS).contains(&request_timeout_secs) {
            return Err(HealthProbePolicyError::RequestTimeoutOutOfBounds {
                value: request_timeout_secs,
            });
        }
        if connect_timeout_secs > request_timeout_secs {
            return Err(HealthProbePolicyError::ConnectExceedsRequest {
                connect: connect_timeout_secs,
                request: request_timeout_secs,
            });
        }
        if !(MIN_SUBPROCESS_GUARD_SLACK_SECS..=MAX_SUBPROCESS_GUARD_SLACK_SECS)
            .contains(&subprocess_guard_slack_secs)
        {
            return Err(HealthProbePolicyError::SubprocessSlackOutOfBounds {
                value: subprocess_guard_slack_secs,
            });
        }
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&poll_interval_secs) {
            return Err(HealthProbePolicyError::PollIntervalOutOfBounds {
                value: poll_interval_secs,
            });
        }
        if !(MIN_OVERALL_DEADLINE_SECS..=MAX_OVERALL_DEADLINE_SECS).contains(&overall_deadline_secs)
        {
            return Err(HealthProbePolicyError::OverallDeadlineOutOfBounds {
                value: overall_deadline_secs,
            });
        }
        let subprocess_timeout = request_timeout_secs.saturating_add(subprocess_guard_slack_secs);
        if subprocess_timeout > overall_deadline_secs {
            return Err(HealthProbePolicyError::SubprocessTimeoutExceedsDeadline {
                subprocess_timeout,
                deadline: overall_deadline_secs,
            });
        }
        if poll_interval_secs > overall_deadline_secs {
            return Err(HealthProbePolicyError::PollIntervalExceedsDeadline {
                poll_interval: poll_interval_secs,
                deadline: overall_deadline_secs,
            });
        }
        Ok(Self {
            connect_timeout_secs,
            request_timeout_secs,
            subprocess_guard_slack_secs,
            poll_interval_secs,
            overall_deadline_secs,
            reuse_hot_target,
        })
    }

    pub const fn dual_spark_vllm_default() -> Self {
        Self {
            connect_timeout_secs: 3,
            request_timeout_secs: 6,
            subprocess_guard_slack_secs: 4,
            poll_interval_secs: 5,
            overall_deadline_secs: 1_200,
            reuse_hot_target: true,
        }
    }

    pub const fn connect_timeout_secs(&self) -> u64 {
        self.connect_timeout_secs
    }

    pub const fn request_timeout_secs(&self) -> u64 {
        self.request_timeout_secs
    }

    pub const fn subprocess_guard_slack_secs(&self) -> u64 {
        self.subprocess_guard_slack_secs
    }

    pub const fn subprocess_timeout_secs(&self) -> u64 {
        self.request_timeout_secs + self.subprocess_guard_slack_secs
    }

    pub const fn poll_interval_secs(&self) -> u64 {
        self.poll_interval_secs
    }

    pub const fn overall_deadline_secs(&self) -> u64 {
        self.overall_deadline_secs
    }

    pub const fn reuse_hot_target(&self) -> bool {
        self.reuse_hot_target
    }

    /// Upper bound on total poll iterations before `overall_deadline_secs` expires.
    pub const fn max_poll_attempts(&self) -> u64 {
        (self.overall_deadline_secs / self.poll_interval_secs) + 1
    }

    /// Canonical bounded `curl` flags guaranteeing both connect and request timeouts.
    pub fn curl_timeout_args(&self) -> Vec<String> {
        vec![
            "-sf".to_string(),
            "--connect-timeout".to_string(),
            self.connect_timeout_secs.to_string(),
            "--max-time".to_string(),
            self.request_timeout_secs.to_string(),
        ]
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(HEALTH_PROBE_CONTRACT_SCHEMA_V1)),
            (
                "connect_timeout_secs",
                JsonValue::UInt(self.connect_timeout_secs),
            ),
            (
                "request_timeout_secs",
                JsonValue::UInt(self.request_timeout_secs),
            ),
            (
                "subprocess_guard_slack_secs",
                JsonValue::UInt(self.subprocess_guard_slack_secs),
            ),
            (
                "subprocess_timeout_secs",
                JsonValue::UInt(self.subprocess_timeout_secs()),
            ),
            (
                "poll_interval_secs",
                JsonValue::UInt(self.poll_interval_secs),
            ),
            (
                "overall_deadline_secs",
                JsonValue::UInt(self.overall_deadline_secs),
            ),
            ("reuse_hot_target", JsonValue::Bool(self.reuse_hot_target)),
            (
                "max_poll_attempts",
                JsonValue::UInt(self.max_poll_attempts()),
            ),
            (
                "curl_timeout_args",
                JsonValue::Array(
                    self.curl_timeout_args()
                        .into_iter()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthProbePhase {
    PreRestartHotCheck,
    PostRestartWait,
}

impl HealthProbePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreRestartHotCheck => "pre_restart_hot_check",
            Self::PostRestartWait => "post_restart_wait",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservedTargetState {
    Healthy {
        served_model_label: String,
        container_pid: u32,
    },
    HttpError {
        status_code: u16,
    },
    ConnectionRefused,
    TimedOut,
    MalformedPayload,
}

impl ObservedTargetState {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Healthy { .. } => "healthy",
            Self::HttpError { .. } => "http_error",
            Self::ConnectionRefused => "connection_refused",
            Self::TimedOut => "timed_out",
            Self::MalformedPayload => "malformed_payload",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdRestartReason {
    HotReuseDisabled,
    DifferentModelServed,
    TargetUnreachable,
    HotProbeTimedOut,
    HotHttpError,
    MalformedHotResponse,
    InvalidHotPid,
}

impl ColdRestartReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HotReuseDisabled => "hot_reuse_disabled",
            Self::DifferentModelServed => "different_model_served",
            Self::TargetUnreachable => "target_unreachable",
            Self::HotProbeTimedOut => "hot_probe_timed_out",
            Self::HotHttpError => "hot_http_error",
            Self::MalformedHotResponse => "malformed_hot_response",
            Self::InvalidHotPid => "invalid_hot_pid",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthProbeFailureCode {
    OverallDeadlineExceeded,
    ServedModelMismatch,
    InvalidContainerPid,
    EmptyRequestedModel,
}

impl HealthProbeFailureCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OverallDeadlineExceeded => "E_HEALTH_DEADLINE_EXCEEDED",
            Self::ServedModelMismatch => "E_SERVED_MODEL_MISMATCH",
            Self::InvalidContainerPid => "E_INVALID_CONTAINER_PID",
            Self::EmptyRequestedModel => "E_EMPTY_REQUESTED_MODEL",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealthProbeDecision {
    ReuseHotTarget {
        served_model_label: String,
        container_pid: u32,
    },
    ReadyAfterReload {
        served_model_label: String,
        container_pid: u32,
    },
    TriggerColdRestart {
        reason: ColdRestartReason,
    },
    RetryAfterPollInterval {
        wait_secs: u64,
        remaining_deadline_secs: u64,
    },
    FailClosed {
        code: HealthProbeFailureCode,
        detail: String,
    },
}

impl HealthProbeDecision {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::ReuseHotTarget { .. } => "reuse_hot_target",
            Self::ReadyAfterReload { .. } => "ready_after_reload",
            Self::TriggerColdRestart { .. } => "trigger_cold_restart",
            Self::RetryAfterPollInterval { .. } => "retry_after_poll_interval",
            Self::FailClosed { .. } => "fail_closed",
        }
    }

    pub fn is_fail_closed(&self) -> bool {
        matches!(self, Self::FailClosed { .. })
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::ReuseHotTarget {
                served_model_label,
                container_pid,
            } => JsonValue::object([
                ("decision", JsonValue::str(self.kind_str())),
                ("served_model_label", JsonValue::str(served_model_label)),
                ("container_pid", JsonValue::UInt(u64::from(*container_pid))),
            ]),
            Self::ReadyAfterReload {
                served_model_label,
                container_pid,
            } => JsonValue::object([
                ("decision", JsonValue::str(self.kind_str())),
                ("served_model_label", JsonValue::str(served_model_label)),
                ("container_pid", JsonValue::UInt(u64::from(*container_pid))),
            ]),
            Self::TriggerColdRestart { reason } => JsonValue::object([
                ("decision", JsonValue::str(self.kind_str())),
                ("reason", JsonValue::str(reason.as_str())),
            ]),
            Self::RetryAfterPollInterval {
                wait_secs,
                remaining_deadline_secs,
            } => JsonValue::object([
                ("decision", JsonValue::str(self.kind_str())),
                ("wait_secs", JsonValue::UInt(*wait_secs)),
                (
                    "remaining_deadline_secs",
                    JsonValue::UInt(*remaining_deadline_secs),
                ),
            ]),
            Self::FailClosed { code, detail } => JsonValue::object([
                ("decision", JsonValue::str(self.kind_str())),
                ("error_code", JsonValue::str(code.as_str())),
                ("detail", JsonValue::str(detail)),
            ]),
        }
    }
}

/// Pure exhaustive health-probe state transition function.
#[must_use]
pub fn decide_health_probe(
    policy: &HealthProbePolicy,
    phase: HealthProbePhase,
    requested_model_label: &str,
    elapsed_secs: u64,
    observed: &ObservedTargetState,
) -> HealthProbeDecision {
    if requested_model_label.is_empty() {
        return HealthProbeDecision::FailClosed {
            code: HealthProbeFailureCode::EmptyRequestedModel,
            detail: "requested model label must be non-empty".to_string(),
        };
    }
    match phase {
        HealthProbePhase::PreRestartHotCheck => {
            if !policy.reuse_hot_target {
                return HealthProbeDecision::TriggerColdRestart {
                    reason: ColdRestartReason::HotReuseDisabled,
                };
            }
            match observed {
                ObservedTargetState::Healthy {
                    served_model_label,
                    container_pid,
                } => {
                    if *container_pid == 0 {
                        HealthProbeDecision::TriggerColdRestart {
                            reason: ColdRestartReason::InvalidHotPid,
                        }
                    } else if served_model_label == requested_model_label {
                        HealthProbeDecision::ReuseHotTarget {
                            served_model_label: served_model_label.clone(),
                            container_pid: *container_pid,
                        }
                    } else {
                        HealthProbeDecision::TriggerColdRestart {
                            reason: ColdRestartReason::DifferentModelServed,
                        }
                    }
                }
                ObservedTargetState::HttpError { .. } => HealthProbeDecision::TriggerColdRestart {
                    reason: ColdRestartReason::HotHttpError,
                },
                ObservedTargetState::ConnectionRefused => HealthProbeDecision::TriggerColdRestart {
                    reason: ColdRestartReason::TargetUnreachable,
                },
                ObservedTargetState::TimedOut => HealthProbeDecision::TriggerColdRestart {
                    reason: ColdRestartReason::HotProbeTimedOut,
                },
                ObservedTargetState::MalformedPayload => HealthProbeDecision::TriggerColdRestart {
                    reason: ColdRestartReason::MalformedHotResponse,
                },
            }
        }
        HealthProbePhase::PostRestartWait => match observed {
            ObservedTargetState::Healthy {
                served_model_label,
                container_pid,
            } => {
                if *container_pid == 0 {
                    HealthProbeDecision::FailClosed {
                        code: HealthProbeFailureCode::InvalidContainerPid,
                        detail: "reloaded container reported PID 0".to_string(),
                    }
                } else if served_model_label != requested_model_label {
                    HealthProbeDecision::FailClosed {
                        code: HealthProbeFailureCode::ServedModelMismatch,
                        detail: format!(
                            "reloaded target serves `{served_model_label}` != requested `{requested_model_label}`"
                        ),
                    }
                } else {
                    HealthProbeDecision::ReadyAfterReload {
                        served_model_label: served_model_label.clone(),
                        container_pid: *container_pid,
                    }
                }
            }
            ObservedTargetState::HttpError { .. }
            | ObservedTargetState::ConnectionRefused
            | ObservedTargetState::TimedOut
            | ObservedTargetState::MalformedPayload => {
                if elapsed_secs >= policy.overall_deadline_secs {
                    HealthProbeDecision::FailClosed {
                        code: HealthProbeFailureCode::OverallDeadlineExceeded,
                        detail: format!(
                            "elapsed {}s reached overall deadline {}s (last state: {})",
                            elapsed_secs,
                            policy.overall_deadline_secs,
                            observed.kind_str()
                        ),
                    }
                } else {
                    let remaining = policy.overall_deadline_secs - elapsed_secs;
                    let wait_secs = policy.poll_interval_secs.min(remaining);
                    HealthProbeDecision::RetryAfterPollInterval {
                        wait_secs,
                        remaining_deadline_secs: remaining,
                    }
                }
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Bounded Contract Harness Suite
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteCaseResult {
    pub case_id: String,
    pub expected_pass: bool,
    pub actual_pass: bool,
    pub expected_error_code: Option<String>,
    pub observed_codes: Vec<String>,
    pub matched: bool,
}

impl SuiteCaseResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("case_id", JsonValue::str(&self.case_id)),
            ("expected_pass", JsonValue::Bool(self.expected_pass)),
            ("actual_pass", JsonValue::Bool(self.actual_pass)),
            (
                "expected_error_code",
                JsonValue::opt_str(self.expected_error_code.as_deref()),
            ),
            (
                "observed_codes",
                JsonValue::Array(self.observed_codes.iter().map(JsonValue::str).collect()),
            ),
            ("matched", JsonValue::Bool(self.matched)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointCustodySuiteReport {
    pub evidence_class: EvidenceClass,
    pub all_checks_passed: bool,
    pub valid_custody_passed: usize,
    pub negative_controls_rejected: usize,
    pub zero_copy_sync_savings_bps: u64,
    pub zero_copy_transfer_bytes: u64,
    pub full_model_bytes: u64,
    pub default_health_policy: HealthProbePolicy,
    pub cases: Vec<SuiteCaseResult>,
}

impl CheckpointCustodySuiteReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("schema", JsonValue::str(CHECKPOINT_CUSTODY_SUITE_SCHEMA_V1)),
            (
                "evidence_class",
                JsonValue::str(self.evidence_class.as_str()),
            ),
            ("all_checks_passed", JsonValue::Bool(self.all_checks_passed)),
            (
                "valid_custody_passed",
                JsonValue::UInt(self.valid_custody_passed as u64),
            ),
            (
                "negative_controls_rejected",
                JsonValue::UInt(self.negative_controls_rejected as u64),
            ),
            (
                "zero_copy_sync_savings_bps",
                JsonValue::UInt(self.zero_copy_sync_savings_bps),
            ),
            (
                "zero_copy_transfer_bytes",
                JsonValue::UInt(self.zero_copy_transfer_bytes),
            ),
            ("full_model_bytes", JsonValue::UInt(self.full_model_bytes)),
            (
                "default_health_policy",
                self.default_health_policy.to_json(),
            ),
            (
                "cases",
                JsonValue::Array(self.cases.iter().map(SuiteCaseResult::to_json).collect()),
            ),
        ])
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Dual-Spark Checkpoint Custody, Zero-Copy Sync & Health-Probe Contract\n\n");
        out.push_str(&format!(
            "- **Evidence class**: `{}`\n",
            self.evidence_class.as_str()
        ));
        out.push_str(&format!(
            "- **All checks passed**: `{}`\n",
            self.all_checks_passed
        ));
        out.push_str(&format!(
            "- **Valid custody controls passed**: `{}`\n",
            self.valid_custody_passed
        ));
        out.push_str(&format!(
            "- **Negative controls rejected**: `{}`\n",
            self.negative_controls_rejected
        ));
        out.push_str(&format!(
            "- **Zero-copy sync savings**: `{} bps` (`{}` B transferred of `{}` B)\n\n",
            self.zero_copy_sync_savings_bps, self.zero_copy_transfer_bytes, self.full_model_bytes
        ));
        out.push_str(
            "| Case | Expected Pass | Actual Pass | Expected Code | Observed Codes | Matched |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for c in &self.cases {
            let exp_code = c.expected_error_code.as_deref().unwrap_or("-");
            let obs = if c.observed_codes.is_empty() {
                "-".to_string()
            } else {
                c.observed_codes.join(", ")
            };
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                c.case_id, c.expected_pass, c.actual_pass, exp_code, obs, c.matched
            ));
        }
        out
    }
}

fn synthetic_base_snapshot(owner_uid: u32) -> CheckpointSnapshot {
    let shard_size: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB per shard (7 shards = 28 GiB)
    let mut entries = Vec::new();
    for idx in 1..=7u64 {
        let name = format!("model-0000{idx}-of-00007.safetensors");
        let sha = sha256_hex(format!("base-shard-{idx}").as_bytes());
        entries.push(CheckpointEntry {
            rel_path: name,
            kind: EntryKind::RegularFile,
            size_bytes: shard_size,
            mode: 0o644,
            uid: owner_uid,
            gid: owner_uid,
            inode: InodeIdentity {
                dev: 2049,
                ino: 1000 + idx,
            },
            nlink: 2,
            sha256: Some(sha),
            symlink_escape_detected: false,
        });
    }
    entries.push(CheckpointEntry {
        rel_path: "model.safetensors.index.json".to_string(),
        kind: EntryKind::RegularFile,
        size_bytes: 65_536,
        mode: 0o644,
        uid: owner_uid,
        gid: owner_uid,
        inode: InodeIdentity {
            dev: 2049,
            ino: 2001,
        },
        nlink: 2,
        sha256: Some(sha256_hex(b"base-index-v1")),
        symlink_escape_detected: false,
    });
    CheckpointSnapshot {
        label: "nemotron-30b-base".to_string(),
        root_uid: owner_uid,
        root_mode: 0o755,
        entries,
    }
}

fn synthetic_valid_clone_snapshot(
    base: &CheckpointSnapshot,
    caller_uid: u32,
) -> CheckpointSnapshot {
    let mut entries = base.entries.clone();
    // Shard 7 is edited in a fresh copy-on-write inode (nlink = 1, distinct ino, new sha256).
    if let Some(shard7) = entries
        .iter_mut()
        .find(|e| e.rel_path == "model-00007-of-00007.safetensors")
    {
        shard7.inode = InodeIdentity {
            dev: 2049,
            ino: 9007,
        };
        shard7.nlink = 1;
        shard7.uid = 0; // Container-written shard, chmodded a+rX -> 0644!
        shard7.gid = 0;
        shard7.mode = 0o644;
        shard7.sha256 = Some(sha256_hex(b"g1-edited-shard-7"));
    }
    entries.push(CheckpointEntry {
        rel_path: "clone_manifest.json".to_string(),
        kind: EntryKind::RegularFile,
        size_bytes: 1_024,
        mode: 0o644,
        uid: 0,
        gid: 0,
        inode: InodeIdentity {
            dev: 2049,
            ino: 9010,
        },
        nlink: 1,
        sha256: Some(sha256_hex(b"clone-manifest-g1")),
        symlink_escape_detected: false,
    });
    entries.push(CheckpointEntry {
        rel_path: "train_receipt.json".to_string(),
        kind: EntryKind::RegularFile,
        size_bytes: 2_048,
        mode: 0o644,
        uid: 0,
        gid: 0,
        inode: InodeIdentity {
            dev: 2049,
            ino: 9011,
        },
        nlink: 1,
        sha256: Some(sha256_hex(b"train-receipt-g1")),
        symlink_escape_detected: false,
    });
    CheckpointSnapshot {
        label: "nemotron-g1-clone".to_string(),
        root_uid: caller_uid,
        root_mode: 0o755,
        entries,
    }
}

fn eval_custody_case(
    case_id: &str,
    expected_pass: bool,
    expected_error_code: Option<CustodyViolationCode>,
    report: &CheckpointCustodyReport,
) -> SuiteCaseResult {
    let actual_pass = report.verdict.is_pass();
    let observed_codes: Vec<String> = report
        .violations
        .iter()
        .map(|v| v.code.as_str().to_string())
        .collect();
    let matched = if expected_pass {
        actual_pass && observed_codes.is_empty()
    } else {
        !actual_pass
            && expected_error_code.is_none_or(|c| observed_codes.iter().any(|o| o == c.as_str()))
    };
    SuiteCaseResult {
        case_id: case_id.to_string(),
        expected_pass,
        actual_pass,
        expected_error_code: expected_error_code.map(|c| c.as_str().to_string()),
        observed_codes,
        matched,
    }
}

/// Run the deterministic pure-core Dual-Spark checkpoint custody, zero-copy sync, and
/// health-probe contract harness suite.
pub fn run_checkpoint_custody_suite() -> Result<CheckpointCustodySuiteReport, String> {
    let caller_uid = 1000u32;
    let base = synthetic_base_snapshot(caller_uid);
    let clone = synthetic_valid_clone_snapshot(&base, caller_uid);

    let mut policy = HardlinkAuditPolicy::dual_spark_default(caller_uid);
    policy
        .declared_edited_shards
        .insert("model-00007-of-00007.safetensors".to_string());

    let mut cases = Vec::new();

    // Case 1: Valid Dual-Spark hardlinked clone with immutable parent and a+rX permissions.
    let valid_report = audit_checkpoint_custody(&policy, &base, Some(&base), Some(&base), &clone)
        .map_err(|e| e.message())?;
    cases.push(eval_custody_case(
        "valid-dual-spark-hardlink-clone",
        true,
        None,
        &valid_report,
    ));

    // Case 2: Negative control — fs.protected_hardlinks=1 with root-owned base shard.
    let mut root_base = base.clone();
    if let Some(first) = root_base.entries.first_mut() {
        first.uid = 0;
    }
    let root_base_report =
        audit_checkpoint_custody(&policy, &root_base, Some(&base), Some(&base), &clone)
            .map_err(|e| e.message())?;
    cases.push(eval_custody_case(
        "reject-protected-hardlinks-root-owned-base",
        false,
        Some(CustodyViolationCode::ProtectedHardlinksOwnerMismatch),
        &root_base_report,
    ));

    // Case 3: Negative control — 0600 root:root clone_manifest.json.
    let mut secret_manifest_clone = clone.clone();
    if let Some(m) = secret_manifest_clone
        .entries
        .iter_mut()
        .find(|e| e.rel_path == "clone_manifest.json")
    {
        m.mode = 0o600;
        m.uid = 0;
    }
    let secret_manifest_report = audit_checkpoint_custody(
        &policy,
        &base,
        Some(&base),
        Some(&base),
        &secret_manifest_clone,
    )
    .map_err(|e| e.message())?;
    cases.push(eval_custody_case(
        "reject-0600-root-clone-manifest",
        false,
        Some(CustodyViolationCode::ClonePermissionNotWorldReadable),
        &secret_manifest_report,
    ));

    // Case 4: Negative control — parent immutability violated after edit.
    let mut mutated_parent = base.clone();
    if let Some(first) = mutated_parent.entries.first_mut() {
        first.sha256 = Some(sha256_hex(b"corrupted-parent-shard-1"));
    }
    let parent_mut_report =
        audit_checkpoint_custody(&policy, &base, Some(&base), Some(&mutated_parent), &clone)
            .map_err(|e| e.message())?;
    cases.push(eval_custody_case(
        "reject-parent-immutability-mutation",
        false,
        Some(CustodyViolationCode::ParentManifestMismatch),
        &parent_mut_report,
    ));

    // Case 5: Negative control — untouched shard copied instead of hardlinked (inode diverged).
    let mut diverged_clone = clone.clone();
    if let Some(shard2) = diverged_clone
        .entries
        .iter_mut()
        .find(|e| e.rel_path == "model-00002-of-00007.safetensors")
    {
        shard2.inode = InodeIdentity {
            dev: 2049,
            ino: 8888,
        };
        shard2.nlink = 1;
    }
    let diverged_report =
        audit_checkpoint_custody(&policy, &base, Some(&base), Some(&base), &diverged_clone)
            .map_err(|e| e.message())?;
    cases.push(eval_custody_case(
        "reject-untouched-shard-inode-divergence",
        false,
        Some(CustodyViolationCode::UntouchedShardInodeDiverged),
        &diverged_report,
    ));

    // Case 6: Negative control — edited shard shares base inode (CoW isolation broken).
    let mut cow_broken_clone = clone.clone();
    if let Some(shard7) = cow_broken_clone
        .entries
        .iter_mut()
        .find(|e| e.rel_path == "model-00007-of-00007.safetensors")
    {
        shard7.inode = InodeIdentity {
            dev: 2049,
            ino: 1007,
        };
    }
    let cow_report =
        audit_checkpoint_custody(&policy, &base, Some(&base), Some(&base), &cow_broken_clone)
            .map_err(|e| e.message())?;
    cases.push(eval_custody_case(
        "reject-edited-shard-sharing-base-inode",
        false,
        Some(CustodyViolationCode::EditedShardSharesBaseInode),
        &cow_report,
    ));

    // Case 7: Negative control — symlink escape inside clone directory.
    let mut symlink_clone = clone.clone();
    symlink_clone.entries.push(CheckpointEntry {
        rel_path: "escape_link".to_string(),
        kind: EntryKind::Symlink,
        size_bytes: 0,
        mode: 0o777,
        uid: caller_uid,
        gid: caller_uid,
        inode: InodeIdentity {
            dev: 2049,
            ino: 9999,
        },
        nlink: 1,
        sha256: None,
        symlink_escape_detected: true,
    });
    let symlink_report =
        audit_checkpoint_custody(&policy, &base, Some(&base), Some(&base), &symlink_clone)
            .map_err(|e| e.message())?;
    cases.push(eval_custody_case(
        "reject-symlink-escape",
        false,
        Some(CustodyViolationCode::SymlinkEscapeOrDisallowed),
        &symlink_report,
    ));

    // Case 8: Valid zero-copy shard sync plan (transfers 1 shard + 3 manifests = ~4 GiB of 28 GiB).
    let sync_budget = ShardSyncBudget::dual_spark_default(caller_uid);
    let sync_plan =
        plan_zero_copy_shard_sync(&base, &clone, &policy.declared_edited_shards, &sync_budget)
            .map_err(|e| e.message())?;
    let sync_ok = sync_plan.verdict.is_pass()
        && sync_plan.hardlink_from_base.len() == 6
        && sync_plan.transfer_files.len() == 4
        && sync_plan.savings_bps >= 8_500;
    cases.push(SuiteCaseResult {
        case_id: "valid-zero-copy-minimal-shard-sync-plan".to_string(),
        expected_pass: true,
        actual_pass: sync_ok,
        expected_error_code: None,
        observed_codes: sync_plan
            .violations
            .iter()
            .map(|v| v.code.as_str().to_string())
            .collect(),
        matched: sync_ok,
    });

    // Case 9: Negative control — accidental 28 GiB un-hardlinked full transfer exceeds 16 GiB cap.
    let mut full_copy_clone = clone.clone();
    for (idx, entry) in full_copy_clone.entries.iter_mut().enumerate() {
        entry.inode = InodeIdentity {
            dev: 2049,
            ino: 50_000 + idx as u64,
        };
        entry.nlink = 1;
    }
    let full_sync_plan = plan_zero_copy_shard_sync(
        &base,
        &full_copy_clone,
        &policy.declared_edited_shards,
        &sync_budget,
    )
    .map_err(|e| e.message())?;
    let full_sync_codes: Vec<String> = full_sync_plan
        .violations
        .iter()
        .map(|v| v.code.as_str().to_string())
        .collect();
    let full_sync_rejected = !full_sync_plan.verdict.is_pass()
        && full_sync_codes
            .iter()
            .any(|c| c == CustodyViolationCode::TransferBudgetExceeded.as_str());
    cases.push(SuiteCaseResult {
        case_id: "reject-28gb-full-copy-sync-overflow".to_string(),
        expected_pass: false,
        actual_pass: full_sync_plan.verdict.is_pass(),
        expected_error_code: Some(
            CustodyViolationCode::TransferBudgetExceeded
                .as_str()
                .to_string(),
        ),
        observed_codes: full_sync_codes,
        matched: full_sync_rejected,
    });

    // Case 10: Bounded health-probe policy — hot reuse, model mismatch cold restart, deadline fail-closed, invalid bounds rejected.
    let hp = HealthProbePolicy::dual_spark_vllm_default();
    let d_reuse = decide_health_probe(
        &hp,
        HealthProbePhase::PreRestartHotCheck,
        "nemotron-g1-clone",
        0,
        &ObservedTargetState::Healthy {
            served_model_label: "nemotron-g1-clone".to_string(),
            container_pid: 4242,
        },
    );
    let d_mismatch_hot = decide_health_probe(
        &hp,
        HealthProbePhase::PreRestartHotCheck,
        "nemotron-g2-clone",
        0,
        &ObservedTargetState::Healthy {
            served_model_label: "nemotron-g1-clone".to_string(),
            container_pid: 4242,
        },
    );
    let d_deadline = decide_health_probe(
        &hp,
        HealthProbePhase::PostRestartWait,
        "nemotron-g2-clone",
        hp.overall_deadline_secs(),
        &ObservedTargetState::TimedOut,
    );
    let bad_policy = HealthProbePolicy::new(15, 5, 4, 5, 1200, true);
    let hp_ok = matches!(d_reuse, HealthProbeDecision::ReuseHotTarget { .. })
        && matches!(
            d_mismatch_hot,
            HealthProbeDecision::TriggerColdRestart {
                reason: ColdRestartReason::DifferentModelServed
            }
        )
        && matches!(
            d_deadline,
            HealthProbeDecision::FailClosed {
                code: HealthProbeFailureCode::OverallDeadlineExceeded,
                ..
            }
        )
        && matches!(
            bad_policy,
            Err(HealthProbePolicyError::ConnectExceedsRequest { .. })
        );
    cases.push(SuiteCaseResult {
        case_id: "valid-bounded-health-probe-contract".to_string(),
        expected_pass: true,
        actual_pass: hp_ok,
        expected_error_code: None,
        observed_codes: Vec::new(),
        matched: hp_ok,
    });

    let valid_custody_passed = cases
        .iter()
        .filter(|c| c.expected_pass && c.matched)
        .count();
    let negative_controls_rejected = cases
        .iter()
        .filter(|c| !c.expected_pass && c.matched)
        .count();
    let all_checks_passed = cases.iter().all(|c| c.matched);

    Ok(CheckpointCustodySuiteReport {
        evidence_class: EvidenceClass::BoundedContractHarness,
        all_checks_passed,
        valid_custody_passed,
        negative_controls_rejected,
        zero_copy_sync_savings_bps: sync_plan.savings_bps,
        zero_copy_transfer_bytes: sync_plan.transfer_bytes,
        full_model_bytes: sync_plan.total_clone_bytes,
        default_health_policy: hp,
        cases,
    })
}

fn req_str<'a>(value: &'a JsonValue, field: &'static str) -> Result<&'a str, CustodyConfigError> {
    value
        .get(field)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CustodyConfigError::InvalidField {
            field,
            detail: format!("missing string field `{field}`"),
        })
}

fn req_u64(value: &JsonValue, field: &'static str) -> Result<u64, CustodyConfigError> {
    value
        .get(field)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| CustodyConfigError::InvalidField {
            field,
            detail: format!("missing unsigned integer field `{field}`"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_passes_all_valid_and_negative_controls() {
        let report = run_checkpoint_custody_suite().unwrap();
        assert!(report.all_checks_passed, "suite failed: {:?}", report.cases);
        assert_eq!(report.valid_custody_passed, 3);
        assert_eq!(report.negative_controls_rejected, 7);
        assert!(report.zero_copy_sync_savings_bps >= 8_500);
        let parsed = crate::json::parse_json(&report.to_json().to_pretty_string()).unwrap();
        assert_eq!(
            parsed.get("all_checks_passed").and_then(JsonValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn snapshot_json_round_trip_and_tamper_detection() {
        let snap = synthetic_base_snapshot(1000);
        let json = snap.to_json().unwrap();
        let decoded = CheckpointSnapshot::from_json(&json).unwrap();
        assert_eq!(decoded, snap);

        // Tampering with manifest_sha256 fails closed.
        let mut map = json.as_object().unwrap().clone();
        map.insert(
            "manifest_sha256".to_string(),
            JsonValue::str("0".repeat(64)),
        );
        let tampered = JsonValue::Object(map);
        assert!(CheckpointSnapshot::from_json(&tampered).is_err());
    }

    #[test]
    fn health_probe_policy_rejects_every_unguarded_bound() {
        assert_eq!(
            HealthProbePolicy::new(0, 6, 4, 5, 1200, true),
            Err(HealthProbePolicyError::ConnectTimeoutOutOfBounds { value: 0 })
        );
        assert_eq!(
            HealthProbePolicy::new(3, 0, 4, 5, 1200, true),
            Err(HealthProbePolicyError::RequestTimeoutOutOfBounds { value: 0 })
        );
        assert_eq!(
            HealthProbePolicy::new(10, 6, 4, 5, 1200, true),
            Err(HealthProbePolicyError::ConnectExceedsRequest {
                connect: 10,
                request: 6
            })
        );
        assert_eq!(
            HealthProbePolicy::new(3, 6, 0, 5, 1200, true),
            Err(HealthProbePolicyError::SubprocessSlackOutOfBounds { value: 0 })
        );
        assert_eq!(
            HealthProbePolicy::new(3, 6, 4, 0, 1200, true),
            Err(HealthProbePolicyError::PollIntervalOutOfBounds { value: 0 })
        );
        assert_eq!(
            HealthProbePolicy::new(3, 6, 4, 5, 4, true),
            Err(HealthProbePolicyError::OverallDeadlineOutOfBounds { value: 4 })
        );
        assert_eq!(
            HealthProbePolicy::new(3, 6, 4, 5, 9, true),
            Err(HealthProbePolicyError::SubprocessTimeoutExceedsDeadline {
                subprocess_timeout: 10,
                deadline: 9
            })
        );
        assert_eq!(
            HealthProbePolicy::new(1, 2, 1, 10, 8, true),
            Err(HealthProbePolicyError::PollIntervalExceedsDeadline {
                poll_interval: 10,
                deadline: 8
            })
        );
    }

    #[test]
    fn unsafe_relative_paths_are_rejected() {
        assert!(is_safe_relative_path("model-00001-of-00007.safetensors"));
        assert!(is_safe_relative_path("subdir/clone_manifest.json"));
        assert!(!is_safe_relative_path("../escape.safetensors"));
        assert!(!is_safe_relative_path("/etc/passwd"));
        assert!(!is_safe_relative_path("dir/../secret"));
        assert!(!is_safe_relative_path("bad;rm -rf /"));
        assert!(!is_safe_relative_path(""));
    }

    #[test]
    fn health_probe_post_restart_retry_and_mismatch_fail_closed() {
        let hp = HealthProbePolicy::dual_spark_vllm_default();
        assert_eq!(
            decide_health_probe(
                &hp,
                HealthProbePhase::PostRestartWait,
                "clone-g2",
                1198,
                &ObservedTargetState::ConnectionRefused
            ),
            HealthProbeDecision::RetryAfterPollInterval {
                wait_secs: 2,
                remaining_deadline_secs: 2
            }
        );
        assert!(matches!(
            decide_health_probe(
                &hp,
                HealthProbePhase::PostRestartWait,
                "clone-g2",
                120,
                &ObservedTargetState::Healthy {
                    served_model_label: "clone-g1".to_string(),
                    container_pid: 99,
                }
            ),
            HealthProbeDecision::FailClosed {
                code: HealthProbeFailureCode::ServedModelMismatch,
                ..
            }
        ));
    }
}
