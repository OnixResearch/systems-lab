use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use systems_lab::json::parse_json;
use systems_lab::sha256::sha256_hex;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "systems-lab-b2-cli-{}-{}",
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

fn verify_bundle_integrity(dir: &Path) {
    let complete = fs::read(dir.join("COMPLETE")).unwrap();
    assert!(complete.is_empty(), "COMPLETE must be 0 bytes");

    let manifest_raw = fs::read_to_string(dir.join("manifest.json")).unwrap();
    assert!(!manifest_raw.contains("/home/"), "manifest leaked /home/");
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
        assert!(!text.contains("/home/"), "artifact {name} leaked /home/");
        if name.ends_with(".json") {
            parse_json(&text).unwrap_or_else(|e| panic!("invalid JSON in {name}: {e}"));
        }
    }
}

#[test]
fn all_batch2_subcommands_are_deterministic_integrity_verified_and_no_overwrite() {
    let tmp = TempDir::new();
    for cmd in [
        "distributed-serving",
        "protected-eval",
        "lifecycle-accounting",
        "durable-benchmark",
        "artifact-readiness",
        "native-tools",
        "task-allocation",
        "batch2-suite",
    ] {
        let first = tmp.0.join(format!("{cmd}-1"));
        let second = tmp.0.join(format!("{cmd}-2"));
        for dir in [&first, &second] {
            let output = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
                .args([cmd, "--out"])
                .arg(dir)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{cmd} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            verify_bundle_integrity(dir);
        }

        // Byte-identical across 2 independent runs
        for entry in fs::read_dir(&first).unwrap() {
            let name = entry.unwrap().file_name();
            assert_eq!(
                fs::read(first.join(&name)).unwrap(),
                fs::read(second.join(&name)).unwrap(),
                "{cmd} artifact {:?} not deterministic",
                name
            );
        }

        // Refuses to overwrite existing directory
        let overwrite = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
            .args([cmd, "--out"])
            .arg(&first)
            .output()
            .unwrap();
        assert!(!overwrite.status.success());
    }
}

#[test]
fn retained_batch2_evidence_matches_live_cli_output() {
    let tmp = TempDir::new();
    let out = tmp.0.join("batch2-live");
    let res = Command::new(env!("CARGO_BIN_EXE_systems-lab"))
        .args(["batch2-suite", "--out"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(res.status.success());
    verify_bundle_integrity(&out);

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let retained = repo_root.join("evidence/batch2");
    verify_bundle_integrity(&retained);

    let mut live_names: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let mut retained_names: Vec<_> = fs::read_dir(&retained)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    live_names.sort();
    retained_names.sort();
    assert_eq!(live_names, retained_names);
    for name in live_names {
        assert_eq!(
            fs::read(out.join(&name)).unwrap(),
            fs::read(retained.join(&name)).unwrap(),
            "evidence/batch2/{:?} drifted from live CLI output",
            name
        );
    }
}
