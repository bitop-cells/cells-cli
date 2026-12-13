use serde_json::Value;
use std::process::Command;

#[test]
fn bad_defaults_fail_closed_without_breaking_offline_plans() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config/bitop-cells");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("host"), "bad host\n").unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_cells-ctl"))
            .env("HOME", home.path())
            .args(args)
            .output()
            .unwrap()
    };
    let bad = run(&["demo"]);
    assert_eq!(bad.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad.stderr).unwrap()["error"],
        "invalid_ssh_alias"
    );
    let plan = run(&[
        "plan",
        "../cells-core/examples/cell.json",
        "../cells-core/examples/fleet.json",
    ]);
    assert!(plan.status.success());
    let invalid = run(&["--host", "other", "sim", "test", "capacity"]);
    assert_eq!(invalid.status.code(), Some(2));
}

#[test]
fn reject_oversized_arguments_before_ssh() {
    let out = Command::new(env!("CARGO_BIN_EXE_cells-ctl"))
        .args(["--host", "placeholder", "exec", "id", &"x".repeat(9000)])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr).unwrap()["error"],
        "request_too_large"
    );
}
