#![cfg(feature = "management")]
use std::process::Command;
#[test]
fn no_controller_means_no_preview_or_ssh_fallback() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config/bitop-cells/link");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.parent().unwrap().join("host"), "invalid alias").unwrap();
    std::fs::write(dir.parent().unwrap().join("fleet"), "invalid alias").unwrap();
    let id = "c-0123456789abcdef0123456789abcdef";
    for marker in ["", "v2", "enabled", "both"] {
        if !marker.is_empty() {
            if marker == "both" {
                std::fs::write(dir.join("enabled"), "").unwrap();
                std::fs::write(dir.join("v2"), "").unwrap();
            } else {
                std::fs::write(dir.join(marker), "").unwrap();
            }
        }
        for args in [
            vec!["preview", id, "8080"],
            vec!["preview", id, "80"],
            vec!["forward", id, "3001", "2"],
            vec!["forward", id, "3001", "0"],
            vec!["forward", id, "3001", "9"],
            vec!["forward", id, "1023", "1"],
            vec!["--host", "test", "forward", id, "3001", "1"],
            vec!["preview-app", id, "3001"],
            vec!["--host", "test", "preview", id, "8080"],
            vec!["preview", "unknown", "8080"],
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_cells-ctl"))
                .env("HOME", home.path())
                .arg("--json")
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            let err: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
            if args == ["preview", id, "8080"] || args == ["forward", id, "3001", "2"] {
                assert_eq!(
                    err["error"],
                    match marker {
                        "v2" => "controller link disabled",
                        "both" => "controller unavailable or identity check failed; no fallback",
                        _ => "v2 controller required",
                    }
                );
            } else {
                assert!(err["error"].is_string());
            }
        }
        if !marker.is_empty() && marker != "both" {
            std::fs::remove_file(dir.join(marker)).unwrap();
        }
    }
}
