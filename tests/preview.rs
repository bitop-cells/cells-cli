#![cfg(feature = "management")]
use std::process::Command;
#[test]
fn no_controller_means_no_preview_or_ssh_fallback() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config/bitop-cells/link");
    std::fs::create_dir_all(&dir).unwrap();
    let id = "c-0123456789abcdef0123456789abcdef";
    for marker in ["", "v2", "enabled"] {
        if !marker.is_empty() {
            std::fs::write(dir.join(marker), "").unwrap();
        }
        for args in [
            vec!["preview", id, "8080"],
            vec!["preview", id, "80"],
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
            assert!(err["error"].is_string());
        }
        if !marker.is_empty() {
            std::fs::remove_file(dir.join(marker)).unwrap();
        }
    }
}
