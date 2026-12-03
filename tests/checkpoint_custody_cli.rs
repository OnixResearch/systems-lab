#![forbid(unsafe_code)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use systems_lab::json::parse_json;
use systems_lab::latent_wire_custody::contains_host_local_path_or_ip;
use systems_lab::sha256::sha256_hex;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "systems-lab-cc-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verify_sealed_bundle(dir: &Path, expect_complete: bool) {
    let complete_path = dir.join("COMPLETE");
    if expect_complete {
        let complete = fs::read(&complete_path).unwrap();
        assert!(complete.is_empty(), "COMPLETE must be 0 bytes");
    } else {
        assert!(
            !complete_path.exists(),
            "COMPLETE must be absent on FAIL_CLOSED"
        );
    }

    let manifest_raw = fs::read_to_string(dir.join("manifest.json")).unwrap();
    assert!(
        contains_host_local_path_or_ip(&manifest_raw).is_none(),
        "manifest leaked host path or IP"
    );
    let manifest = parse_json(&manifest_raw).unwrap();
    let digests = manifest
        .get("artifact_sha256")
        .unwrap()
        .as_object()
        .unwrap();
    assert!(!digests.is_empty());

    for (name, expected_val) in digests {
        let expected = expected_val.as_str().unwrap();
        let bytes = fs::read(dir.join(name)).unwrap();
        assert_eq!(sha256_hex(&bytes), expected, "SHA-256 mismatch for {name}");
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            contains_host_local_path_or_ip(&text).is_none(),
            "artifact {name} leaked host path or IP: {text}"
        );
        if name.ends_with(".json") {
            parse_json(&text).unwrap_or_else(|e| panic!("invalid JSON in {name}: {e}"));
        }
    }
}

fn set_world_readable(path: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        let mode = if is_dir { 0o755 } else { 0o644 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir);
    }
}

fn create_base_and_hardlinked_clone(root: &Path) -> (PathBuf, PathBuf) {
    let base = root.join("base");
    let clone = root.join("clone");
    fs::create_dir(&base).unwrap();
    fs::create_dir(&clone).unwrap();
    set_world_readable(&base, true);
    set_world_readable(&clone, true);

    for idx in 1..=3 {
        let name = format!("model-0000{idx}-of-00003.safetensors");
        let payload = vec![idx as u8; 4096];
        let base_file = base.join(&name);
        fs::write(&base_file, &payload).unwrap();
        set_world_readable(&base_file, false);
        if idx < 3 {
            // Untouched shards: true hardlink sharing inode with base!
            fs::hard_link(&base_file, clone.join(&name)).unwrap();
        } else {
            // Edited shard 3: distinct Copy-on-Write file with modified bytes!
            let edited = clone.join(&name);
            fs::write(&edited, vec![0xEE; 4096]).unwrap();
            set_world_readable(&edited, false);
        }
    }

    let index_bytes = br#"{"metadata":{"total_size":12288},"weight_map":{"w":"model-00003-of-00003.safetensors"}}"#;
    let base_idx = base.join("model.safetensors.index.json");
    fs::write(&base_idx, index_bytes).unwrap();
    set_world_readable(&base_idx, false);
    fs::hard_link(&base_idx, clone.join("model.safetensors.index.json")).unwrap();

    // Include a float field in clone_manifest.json to verify shell parser tolerates external floats!
    let manifest_bytes =
        br#"{"edited_shards":["model-00003-of-00003.safetensors"],"learning_rate":0.0001}"#;
    let clone_manifest = clone.join("clone_manifest.json");
    fs::write(&clone_manifest, manifest_bytes).unwrap();
    set_world_readable(&clone_manifest, false);

    let receipt = clone.join("train_receipt.json");
    fs::write(&receipt, br#"{"generation":"g1","steps":12}"#).unwrap();
    set_world_readable(&receipt, false);

    (base, clone)
}

#[test]
fn checkpoint_custody_suite_cli_is_deterministic_and_verified() {
    let tmp = TempDir::new();
    let out1 = tmp.0.join("suite-1");
    let out2 = tmp.0.join("suite-2");
    for dir in [&out1, &out2] {
        let out = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args(["checkpoint-custody-suite", "--out"])
            .arg(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "suite failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_sealed_bundle(dir, true);
    }
    for name in ["results.json", "summary.md", "manifest.json", "COMPLETE"] {
        assert_eq!(
            fs::read(out1.join(name)).unwrap(),
            fs::read(out2.join(name)).unwrap(),
            "{name} not deterministic"
        );
    }
    let json = parse_json(&fs::read_to_string(out1.join("results.json")).unwrap()).unwrap();
    assert_eq!(
        json.get("all_checks_passed").and_then(|v| v.as_bool()),
        Some(true)
    );
}

#[test]
fn live_hardlink_custody_pass_and_all_platform_failure_controls() {
    let tmp = TempDir::new();
    let (base, clone) = create_base_and_hardlinked_clone(&tmp.0);

    // 1. Capture pre-edit parent snapshot.
    let snap_out = tmp.0.join("parent-before-snap");
    let snap = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args(["snapshot-checkpoint", "--dir"])
        .arg(&base)
        .args(["--label", "parent-before", "--out"])
        .arg(&snap_out)
        .output()
        .unwrap();
    assert!(
        snap.status.success(),
        "snapshot failed: {}",
        String::from_utf8_lossy(&snap.stderr)
    );
    verify_sealed_bundle(&snap_out, true);

    // 2. Valid live audit PASSES with zero-copy sync plan.
    let pass_out = tmp.0.join("audit-pass");
    let pass = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args(["audit-checkpoint-custody", "--base-dir"])
        .arg(&base)
        .arg("--clone-dir")
        .arg(&clone)
        .arg("--parent-before-manifest")
        .arg(snap_out.join("snapshot.json"))
        .args(["--protected-hardlinks", "enforced", "--out"])
        .arg(&pass_out)
        .output()
        .unwrap();
    assert!(
        pass.status.success(),
        "valid custody audit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pass.stdout),
        String::from_utf8_lossy(&pass.stderr)
    );
    verify_sealed_bundle(&pass_out, true);
    let pass_json =
        parse_json(&fs::read_to_string(pass_out.join("results.json")).unwrap()).unwrap();
    assert_eq!(
        pass_json.get("verdict").and_then(|v| v.as_str()),
        Some("PASS")
    );
    let sync_plan = pass_json.get("shard_sync_plan").unwrap();
    assert_eq!(
        sync_plan
            .get("hardlink_from_base")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        sync_plan
            .get("savings_bps")
            .and_then(|v| v.as_u64())
            .unwrap()
            >= 6_000,
        "expected >=60% zero-copy savings"
    );

    // 3. Negative control: fs.protected_hardlinks=1 ownership mismatch (different caller UID).
    let owner_out = tmp.0.join("audit-owner-mismatch");
    let owner = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args(["audit-checkpoint-custody", "--base-dir"])
        .arg(&base)
        .arg("--clone-dir")
        .arg(&clone)
        .args([
            "--caller-uid",
            "99999",
            "--protected-hardlinks",
            "enforced",
            "--out",
        ])
        .arg(&owner_out)
        .output()
        .unwrap();
    assert_eq!(owner.status.code(), Some(1));
    verify_sealed_bundle(&owner_out, false);
    let owner_raw = fs::read_to_string(owner_out.join("results.json")).unwrap();
    assert!(owner_raw.contains("E_PROTECTED_HARDLINKS_OWNER_MISMATCH"));

    // 4. Negative control: 0600 clone_manifest.json fails closed.
    #[cfg(unix)]
    {
        let manifest_path = clone.join("clone_manifest.json");
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        let perm_out = tmp.0.join("audit-0600");
        let perm = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args(["audit-checkpoint-custody", "--base-dir"])
            .arg(&base)
            .arg("--clone-dir")
            .arg(&clone)
            .args(["--protected-hardlinks", "enforced", "--out"])
            .arg(&perm_out)
            .output()
            .unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(perm.status.code(), Some(1));
        verify_sealed_bundle(&perm_out, false);
        let perm_raw = fs::read_to_string(perm_out.join("results.json")).unwrap();
        assert!(perm_raw.contains("E_CLONE_NOT_WORLD_READABLE"));
    }

    // 5. Negative control: symlink escape inside clone fails closed.
    #[cfg(unix)]
    {
        let link_path = clone.join("escape_link");
        symlink("/etc/hosts", &link_path).unwrap();
        let sym_out = tmp.0.join("audit-symlink");
        let sym = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args(["audit-checkpoint-custody", "--base-dir"])
            .arg(&base)
            .arg("--clone-dir")
            .arg(&clone)
            .args(["--protected-hardlinks", "enforced", "--out"])
            .arg(&sym_out)
            .output()
            .unwrap();
        fs::remove_file(&link_path).unwrap();
        assert_eq!(sym.status.code(), Some(1));
        verify_sealed_bundle(&sym_out, false);
        let sym_raw = fs::read_to_string(sym_out.join("results.json")).unwrap();
        assert!(sym_raw.contains("E_SYMLINK_DISALLOWED"));
    }

    // 6. Negative control: untouched shard replaced with non-hardlinked copy fails closed.
    {
        let shard2_clone = clone.join("model-00002-of-00003.safetensors");
        let shard2_bytes = fs::read(&shard2_clone).unwrap();
        fs::remove_file(&shard2_clone).unwrap();
        fs::write(&shard2_clone, &shard2_bytes).unwrap();
        set_world_readable(&shard2_clone, false);

        let div_out = tmp.0.join("audit-inode-diverged");
        let div = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args(["audit-checkpoint-custody", "--base-dir"])
            .arg(&base)
            .arg("--clone-dir")
            .arg(&clone)
            .args(["--protected-hardlinks", "enforced", "--out"])
            .arg(&div_out)
            .output()
            .unwrap();
        assert_eq!(div.status.code(), Some(1));
        verify_sealed_bundle(&div_out, false);
        let div_raw = fs::read_to_string(div_out.join("results.json")).unwrap();
        assert!(div_raw.contains("E_UNTOUCHED_SHARD_INODE_DIVERGED"));

        // Restore hardlink.
        fs::remove_file(&shard2_clone).unwrap();
        fs::hard_link(base.join("model-00002-of-00003.safetensors"), &shard2_clone).unwrap();
    }

    // 7. Negative control: transfer budget overflow fails closed.
    {
        let budget_out = tmp.0.join("audit-budget-overflow");
        let budget = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args(["audit-checkpoint-custody", "--base-dir"])
            .arg(&base)
            .arg("--clone-dir")
            .arg(&clone)
            .args(["--max-transfer-bytes", "16", "--out"])
            .arg(&budget_out)
            .output()
            .unwrap();
        assert_eq!(budget.status.code(), Some(1));
        verify_sealed_bundle(&budget_out, false);
        let budget_raw = fs::read_to_string(budget_out.join("results.json")).unwrap();
        assert!(budget_raw.contains("E_TRANSFER_BUDGET_EXCEEDED"));
    }

    // 8. Negative control: parent mutation after snapshot fails closed with immutability violation.
    {
        let base_shard1 = base.join("model-00001-of-00003.safetensors");
        fs::write(&base_shard1, vec![0x99; 4096]).unwrap();
        set_world_readable(&base_shard1, false);
        let mut_out = tmp.0.join("audit-parent-mutated");
        let mutated = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args(["audit-checkpoint-custody", "--base-dir"])
            .arg(&base)
            .arg("--clone-dir")
            .arg(&clone)
            .arg("--parent-before-manifest")
            .arg(snap_out.join("snapshot.json"))
            .args(["--out"])
            .arg(&mut_out)
            .output()
            .unwrap();
        assert_eq!(mutated.status.code(), Some(1));
        verify_sealed_bundle(&mut_out, false);
        let mut_raw = fs::read_to_string(mut_out.join("results.json")).unwrap();
        assert!(mut_raw.contains("E_PARENT_IMMUTABILITY_VIOLATION"));
        assert!(mut_raw.contains("E_PARENT_FILE_MODIFIED"));
    }
}

#[test]
fn plan_health_probe_cli_enforces_bounds_and_decisions() {
    let tmp = TempDir::new();

    // 1. Hot reuse passes.
    let hot_out = tmp.0.join("hp-hot");
    let hot = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args([
            "plan-health-probe",
            "--phase",
            "pre-restart",
            "--requested-model",
            "nemotron-g1",
            "--observed",
            "healthy",
            "--served-model",
            "nemotron-g1",
            "--container-pid",
            "1234",
            "--reuse-hot-target",
            "true",
            "--out",
        ])
        .arg(&hot_out)
        .output()
        .unwrap();
    assert!(hot.status.success());
    verify_sealed_bundle(&hot_out, true);
    let hot_json = parse_json(&fs::read_to_string(hot_out.join("results.json")).unwrap()).unwrap();
    assert_eq!(
        hot_json
            .get("decision")
            .and_then(|d| d.get("decision"))
            .and_then(|v| v.as_str()),
        Some("reuse_hot_target")
    );

    // 2. Post-restart deadline exceeded fails closed (exit 1, no COMPLETE).
    let fail_out = tmp.0.join("hp-deadline");
    let fail = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args([
            "plan-health-probe",
            "--phase",
            "post-restart",
            "--requested-model",
            "nemotron-g2",
            "--observed",
            "timed-out",
            "--elapsed-secs",
            "1200",
            "--overall-deadline-secs",
            "1200",
            "--out",
        ])
        .arg(&fail_out)
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));
    verify_sealed_bundle(&fail_out, false);
    let fail_raw = fs::read_to_string(fail_out.join("results.json")).unwrap();
    assert!(fail_raw.contains("E_HEALTH_DEADLINE_EXCEEDED"));

    // 3. Invalid unguarded bounds rejected with exit 2 and no directory created.
    let bad_out = tmp.0.join("hp-invalid");
    let bad = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args([
            "plan-health-probe",
            "--phase",
            "pre-restart",
            "--requested-model",
            "nemotron-g1",
            "--observed",
            "timed-out",
            "--connect-timeout-secs",
            "20",
            "--request-timeout-secs",
            "5",
            "--out",
        ])
        .arg(&bad_out)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(!bad_out.exists());
}
