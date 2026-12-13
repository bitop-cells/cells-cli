use std::io::Write;
use std::process::{Command, Output, Stdio};

fn plan(request: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cells-ctl"))
        .args(["plan", "-", "../cells-core/examples/fleet.json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn stdin_returns_a_machine_readable_plan() {
    let out = plan(include_str!("../../cells-core/examples/cell.json"));
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let data: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(data["status"], "placeable");
    assert_eq!(data["plan"]["proposed_host"], "coder-02");
}

#[test]
fn malformed_spec_does_not_echo_input() {
    let out = plan(r#"{"unexpected_field":"never-echo"}"#);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let data: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(data["error"], "invalid_cell_json");
    assert!(!data.to_string().contains("never-echo"));
}

#[test]
fn documented_example_matches_the_wire_contract() {
    let mut request: serde_json::Value =
        serde_json::from_str(include_str!("../../cells-core/examples/cell.json")).unwrap();
    request["resources"]["scratch_gib"] = 61.into();
    let out = plan(&request.to_string());
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let actual: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        actual,
        serde_json::json!({
            "status":"unschedulable",
            "plan":{
                "cell":request,
                "proposed_host":null,
                "evaluations":[
                    {"host":"coder-01","reasons":["insufficient_memory","insufficient_scratch"]},
                    {"host":"coder-02","reasons":["insufficient_scratch"]},
                    {"host":"coder-03","reasons":["unsupported_isolation"]}
                ]
            }
        })
    );
}

#[cfg(not(feature = "management"))]
#[test]
fn planner_binary_refuses_every_other_route() {
    for args in [
        &["sim", "unused.db", "capacity"][..],
        &["--host", "unused", "plan"],
        &["--json", "hosts"],
        &["demo"],
        &["__pilot-v1"],
        &["__pilot-shell-v1"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_cells-ctl"))
            .args(args)
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
        assert_eq!(error["error"], "planner_only");
    }
}

#[cfg(unix)]
#[test]
fn guest_script_matches_this_build_and_preserves_a_prior_result() {
    use std::{fs, os::unix::fs::symlink};
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    fs::create_dir(&project).unwrap();
    symlink(env!("CARGO_BIN_EXE_cells-ctl"), project.join("app")).unwrap();
    symlink(
        std::env::current_dir().unwrap().join("tests"),
        project.join("tests"),
    )
    .unwrap();
    let verify = || {
        Command::new("sh")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/verify-planner.sh"))
            .current_dir(&project)
            .output()
            .unwrap()
    };
    let result = verify();
    assert!(result.status.success(), "{result:?}");
    let output = tmp.path().join("plan.json");
    assert_eq!(
        fs::read(&output).unwrap(),
        include_bytes!("planner/expected.json")
    );
    fs::remove_dir_all(project.join("results")).unwrap();
    fs::write(&output, "preserve me").unwrap();
    assert!(!verify().status.success());
    assert_eq!(fs::read(output).unwrap(), b"preserve me");
}
