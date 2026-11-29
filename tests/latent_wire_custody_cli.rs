#![forbid(unsafe_code)]

use std::fs;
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
            "systems-lab-lwc-cli-{}-{}",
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

fn verify_bundle(dir: &Path) {
    let complete = fs::read(dir.join("COMPLETE")).unwrap();
    assert!(complete.is_empty(), "COMPLETE must be 0 bytes");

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
            "artifact {name} leaked host path or IP"
        );
        if name.ends_with(".json") {
            parse_json(&text).unwrap_or_else(|e| panic!("invalid JSON in {name}: {e}"));
        }
    }
}

#[test]
fn latent_wire_custody_default_off_and_enabled_are_deterministic_and_verified() {
    let tmp = TempDir::new();

    // 1. Default-off control
    let off1 = tmp.0.join("off-1");
    let off2 = tmp.0.join("off-2");
    for dir in [&off1, &off2] {
        let out = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args(["latent-wire-custody", "--out"])
            .arg(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "default-off failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_bundle(dir);
    }
    for name in ["results.json", "summary.md", "manifest.json", "COMPLETE"] {
        assert_eq!(
            fs::read(off1.join(name)).unwrap(),
            fs::read(off2.join(name)).unwrap(),
            "default-off {name} not deterministic"
        );
    }
    let off_json = parse_json(&fs::read_to_string(off1.join("results.json")).unwrap()).unwrap();
    assert_eq!(
        off_json.get("default_off").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        off_json.get("experiment_enabled").and_then(|v| v.as_bool()),
        Some(false)
    );

    // 2. Opt-in enabled run x2
    let on1 = tmp.0.join("on-1");
    let on2 = tmp.0.join("on-2");
    for (dir, args) in [
        (&on1, ["--enable-experiment", "--out"]),
        (&on2, ["--enable-experiment", "--out"]),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .arg("latent-wire-custody")
            .args(args)
            .arg(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "enabled run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_bundle(dir);
    }
    for name in ["results.json", "summary.md", "manifest.json", "COMPLETE"] {
        assert_eq!(
            fs::read(on1.join(name)).unwrap(),
            fs::read(on2.join(name)).unwrap(),
            "enabled {name} not deterministic"
        );
    }

    let on_json = parse_json(&fs::read_to_string(on1.join("results.json")).unwrap()).unwrap();
    assert_eq!(
        on_json.get("all_checks_passed").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        on_json.get("z8_payload_bytes").and_then(|v| v.as_u64()),
        Some(256)
    );
    assert_eq!(
        on_json.get("compact_wire_bytes").and_then(|v| v.as_u64()),
        Some(256)
    );
    assert_eq!(
        on_json.get("framed_wire_bytes").and_then(|v| v.as_u64()),
        Some(288)
    );
    assert_eq!(
        on_json
            .get("lockbox_second_replay_refused_rc1")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        on_json.get("valid_custody_passed").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        on_json
            .get("negative_custody_rejected")
            .and_then(|v| v.as_u64()),
        Some(8)
    );

    // 3. Refuses overwrite
    let overwrite = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args(["latent-wire-custody", "--enable-experiment", "--out"])
        .arg(&on1)
        .output()
        .unwrap();
    assert!(!overwrite.status.success());
}

#[test]
fn retained_latent_wire_custody_evidence_matches_live_cli_output() {
    let tmp = TempDir::new();
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));

    for (subdir, enabled) in [("default-off", false), ("enabled", true)] {
        let retained = repo_root.join("evidence/latent-wire-custody").join(subdir);
        verify_bundle(&retained);

        let live = tmp.0.join(format!("live-{subdir}"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_systems-lab"));
        cmd.arg("latent-wire-custody");
        if enabled {
            cmd.arg("--enable-experiment");
        }
        cmd.arg("--out").arg(&live);
        let res = cmd.output().unwrap();
        assert!(res.status.success());
        verify_bundle(&live);

        for name in ["results.json", "summary.md", "manifest.json", "COMPLETE"] {
            assert_eq!(
                fs::read(live.join(name)).unwrap(),
                fs::read(retained.join(name)).unwrap(),
                "evidence/latent-wire-custody/{subdir}/{name} drifted from live CLI output"
            );
        }
    }
}
