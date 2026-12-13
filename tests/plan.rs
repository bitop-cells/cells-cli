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
