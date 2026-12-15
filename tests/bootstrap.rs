#![cfg(feature = "management")]

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::{Command, Output},
};

fn run_cli(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cells-ctl"))
        .env("HOME", home)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn init_systemd_and_k8s_cli_end_to_end() {
    let home = tempfile::tempdir().unwrap();
    let tmp = tempfile::tempdir().unwrap();

    // Systemd mode.
    let systemd_dir = tmp.path().join("cp-systemd");
    let out = run_cli(
        home.path(),
        &[
            "init",
            "--output",
            systemd_dir.to_str().unwrap(),
            "--domain",
            "cells.example.com",
            "--region",
            "us-east",
            "--pool",
            "core",
            "--mode",
            "systemd",
            "--token-ttl",
            "1200",
        ],
    );
    assert!(
        out.status.success(),
        "init systemd failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["status"], "initialized");
    assert_eq!(body["mode"], "systemd");
    let join_cmd = body["join_command"].as_str().unwrap();
    assert!(join_cmd.starts_with(
        "cells-ctl join --server https://cells.example.com:8443 --token cells_jt_v1."
    ));
    assert!(join_cmd.ends_with("--region us-east --pool core"));

    assert_eq!(
        fs::metadata(&systemd_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(systemd_dir.join("bootstrap.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(systemd_dir.join("join-token.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        systemd_dir
            .join("systemd/cells-controller.service")
            .is_file()
    );
    assert!(systemd_dir.join("systemd/cells-portal.service").is_file());

    // K8s mode.
    let k8s_dir = tmp.path().join("cp-k8s");
    let out_k8s = run_cli(
        home.path(),
        &[
            "init",
            "--output",
            k8s_dir.to_str().unwrap(),
            "--domain",
            "k8s.example.com",
            "--region",
            "eu-central",
            "--pool",
            "workers",
            "--mode",
            "k8s",
        ],
    );
    assert!(
        out_k8s.status.success(),
        "init k8s failed: {}",
        String::from_utf8_lossy(&out_k8s.stderr)
    );
    let body_k8s: Value = serde_json::from_slice(&out_k8s.stdout).unwrap();
    assert_eq!(body_k8s["mode"], "k8s");
    assert!(k8s_dir.join("k8s/values.yaml").is_file());
    assert!(k8s_dir.join("k8s/manifests.yaml").is_file());
    assert_eq!(
        fs::metadata(k8s_dir.join("k8s/values.yaml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn init_and_join_reject_host_flag_and_invalid_inputs() {
    let home = tempfile::tempdir().unwrap();
    let tmp = tempfile::tempdir().unwrap();

    // Offline commands must reject --host.
    let with_host = run_cli(
        home.path(),
        &[
            "--host",
            "remote-01",
            "init",
            "--output",
            tmp.path().join("x").to_str().unwrap(),
            "--domain",
            "cells.example.com",
            "--region",
            "us-east",
            "--pool",
            "dev",
        ],
    );
    assert_eq!(with_host.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&with_host.stderr).unwrap()["error"],
        "offline_command_does_not_take_host"
    );

    // World-writable directory rejected via CLI.
    let ww = tmp.path().join("ww");
    fs::create_dir(&ww).unwrap();
    fs::set_permissions(&ww, fs::Permissions::from_mode(0o777)).unwrap();
    let bad_ww = run_cli(
        home.path(),
        &[
            "init",
            "--output",
            ww.to_str().unwrap(),
            "--domain",
            "cells.example.com",
            "--region",
            "us-east",
            "--pool",
            "dev",
        ],
    );
    assert_eq!(bad_ww.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_ww.stderr).unwrap()["error"],
        "world_writable_output_path"
    );

    // Plaintext HTTP rejected by join.
    let bad_http = run_cli(
        home.path(),
        &[
            "join",
            "--server",
            "http://cells.example.com:8443",
            "--token",
            "cells_jt_v1.invalid.invalid",
            "--region",
            "us-east",
            "--pool",
            "dev",
            "--dry-run",
        ],
    );
    assert_eq!(bad_http.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_http.stderr).unwrap()["error"],
        "invalid_server_url"
    );

    // Malformed token rejected by join.
    let bad_tok = run_cli(
        home.path(),
        &[
            "join",
            "--server",
            "https://cells.example.com:8443",
            "--token",
            "not-a-valid-token",
            "--region",
            "us-east",
            "--pool",
            "dev",
            "--dry-run",
        ],
    );
    assert_eq!(bad_tok.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_tok.stderr).unwrap()["error"],
        "invalid_join_token"
    );
}

#[test]
fn join_dry_run_accepts_init_minted_token_and_reports_structured_preflight() {
    let home = tempfile::tempdir().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let cp_dir = tmp.path().join("cp");
    let worker_dir = tmp.path().join("worker");

    let init_out = run_cli(
        home.path(),
        &[
            "init",
            "--output",
            cp_dir.to_str().unwrap(),
            "--domain",
            "cells.example.com",
            "--region",
            "us-east",
            "--pool",
            "general",
        ],
    );
    assert!(init_out.status.success());
    let token_json: Value =
        serde_json::from_slice(&fs::read(cp_dir.join("join-token.json")).unwrap()).unwrap();
    let token = token_json["token"].as_str().unwrap();

    // Region mismatch must fail before preflight.
    let mismatch = run_cli(
        home.path(),
        &[
            "join",
            "--server",
            "https://cells.example.com:8443",
            "--token",
            token,
            "--region",
            "eu-west",
            "--pool",
            "general",
            "--dry-run",
        ],
    );
    assert_eq!(mismatch.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&mismatch.stderr).unwrap()["error"],
        "token_region_mismatch"
    );

    // Dry run with matching parameters executes real local preflight and writes nothing.
    let join_out = run_cli(
        home.path(),
        &[
            "join",
            "--server",
            "https://cells.example.com:8443",
            "--token",
            token,
            "--region",
            "us-east",
            "--pool",
            "general",
            "--output",
            worker_dir.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert!(
        !worker_dir.exists(),
        "dry-run must never create output directory"
    );
    if join_out.status.success() {
        let body: Value = serde_json::from_slice(&join_out.stdout).unwrap();
        assert_eq!(body["status"], "dry_run");
        assert_eq!(body["preflight"]["ready"], true);
        assert_eq!(body["enrollment_request"]["region"], "us-east");
        assert_eq!(body["enrollment_request"]["pool"], "general");
    } else {
        assert_eq!(join_out.status.code(), Some(2));
        let body: Value = serde_json::from_slice(&join_out.stderr).unwrap();
        assert_eq!(body["error"], "preflight_failed");
        assert_eq!(body["preflight"]["ready"], false);
        assert!(body["preflight"]["checks"].is_array());
    }
}
