#![cfg(feature = "management")]

use serde_json::Value;
use std::process::Command;

#[test]
fn explicit_delete_restores_the_initial_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_cells-ctl"))
            .arg("sim")
            .arg(tmp.path().join("cells.db"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let data: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(data["simulation"], true);
        data
    };
    run(&["init", "../cells-core/examples/fleet.json"]);
    let before = run(&["capacity"]);
    let created = run(&["create", "test-key", "../cells-core/examples/cell.json"]);
    let id = created["cell"]["id"].as_str().unwrap();
    assert_eq!(run(&["stop", id, "1"])["cell"]["state"], "stopped");
    assert_ne!(before, run(&["capacity"]));
    assert_eq!(run(&["delete", id, "1"])["cell"]["state"], "deleted");
    assert_eq!(before, run(&["capacity"]));
}
