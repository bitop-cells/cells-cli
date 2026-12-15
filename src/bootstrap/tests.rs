use super::{
    BootstrapMode, EnrollTransport, InitConfig, JoinConfig, build_curl_enroll_args, execute_init,
    execute_join, execute_join_with_transport, is_dynamic_join_token, parse_init_args,
    parse_join_args,
    preflight::{HostObservation, PreflightProbe, PreflightReport, parse_df_available_gib},
    token::{JoinToken, ParsedJoinToken, hex_encode, hmac_sha256},
    validate_domain, validate_public_key_b64, validate_server_url, validate_wg_endpoint,
    validate_wireguard_pubkey,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD},
};
use serde_json::Value;
use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
};

struct MockProbe(HostObservation);

impl PreflightProbe for MockProbe {
    fn observe(&self, _disk_path: &Path) -> HostObservation {
        self.0.clone()
    }
}

fn obs_dual() -> HostObservation {
    HostObservation {
        os: "linux".into(),
        arch: "x86_64".into(),
        kvm_available: true,
        firecracker_available: true,
        containerd_available: true,
        runc_available: true,
        cgroup_v2: true,
        available_disk_gib: 64,
    }
}

fn obs_kvm_only() -> HostObservation {
    HostObservation {
        containerd_available: false,
        runc_available: false,
        ..obs_dual()
    }
}

fn obs_containerd_only() -> HostObservation {
    HostObservation {
        kvm_available: false,
        firecracker_available: false,
        ..obs_dual()
    }
}

fn obs_no_runtime() -> HostObservation {
    HostObservation {
        kvm_available: false,
        firecracker_available: false,
        containerd_available: false,
        runc_available: false,
        ..obs_dual()
    }
}

const SAMPLE_NOW: u64 = 1_760_000_000;
const SAMPLE_FP: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn mint_sample_token(
    server_url: &str,
    allow_insecure_local: bool,
    issued_at: u64,
    ttl: u64,
) -> (String, [u8; 32]) {
    let key = [0x42u8; 32];
    let payload = JoinToken {
        token_id: "jt_0123456789abcdef0123456789abcdef".into(),
        server_url: server_url.into(),
        region: "us-east".into(),
        pool: "general".into(),
        issued_at,
        expires_at: issued_at + ttl,
        single_use: true,
        fingerprint: SAMPLE_FP.into(),
    };
    let signed = payload.sign(&key, allow_insecure_local).unwrap();
    (signed.encoded, key)
}

#[test]
fn hmac_sha256_matches_rfc4231_vectors() {
    // RFC 4231 Test Case 1
    let key1 = [0x0bu8; 20];
    let mac1 = hmac_sha256(&key1, b"Hi There");
    assert_eq!(
        hex_encode(&mac1),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );

    // RFC 4231 Test Case 2
    let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex_encode(&mac2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn init_systemd_generates_complete_private_bundle_and_verifiable_token() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("control-plane");
    let cfg = InitConfig {
        output: out.clone(),
        domain: "cells.example.com".into(),
        region: "us-east".into(),
        pool: "general".into(),
        mode: BootstrapMode::Systemd,
        token_ttl: 1800,
    };

    let result = execute_init(&cfg, SAMPLE_NOW).unwrap();
    assert_eq!(result["status"], "initialized");
    assert_eq!(result["mode"], "systemd");
    assert_eq!(result["controller_url"], "https://cells.example.com:8443");
    assert_eq!(result["portal_url"], "https://portal.cells.example.com");

    // Verify 0700 directory permissions and 0600 file permissions.
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(out.join("systemd"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for rel in [
        "bootstrap.json",
        "join-token.json",
        "systemd/cells-controller.service",
        "systemd/cells-portal.service",
    ] {
        let p = out.join(rel);
        assert!(p.is_file(), "missing {rel}");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600,
            "expected 0600 on {rel}"
        );
    }
    assert!(!out.join("k8s").exists());

    // Validate bootstrap.json contents.
    let bootstrap: Value =
        serde_json::from_slice(&fs::read(out.join("bootstrap.json")).unwrap()).unwrap();
    assert_eq!(bootstrap["domain"], "cells.example.com");
    assert_eq!(bootstrap["region"], "us-east");
    assert_eq!(bootstrap["pool"], "general");
    assert_eq!(bootstrap["tls"]["min_version"], "TLSv1.3");
    assert_eq!(bootstrap["tls"]["key_exchange"][0], "X25519MLKEM768");
    let sql = bootstrap["postgres"]["init_sql"].as_str().unwrap();
    assert!(sql.contains("CREATE TABLE IF NOT EXISTS cells_host_enrollments"));
    assert!(sql.contains("VALUES ('general', 'us-east'"));
    assert_eq!(bootstrap["initial_admin"]["role"], "operator");
    assert_eq!(
        bootstrap["initial_admin"]["approval_endpoint"],
        "POST /v1/admin/hosts/{host}/approve"
    );
    assert_eq!(bootstrap["initial_pools"][0]["name"], "general");

    // Validate join-token.json and cryptographic + expiry verification.
    let token_file: Value =
        serde_json::from_slice(&fs::read(out.join("join-token.json")).unwrap()).unwrap();
    let encoded = token_file["token"].as_str().unwrap();
    let key_bytes = URL_SAFE_NO_PAD
        .decode(token_file["signing_key_b64"].as_str().unwrap())
        .unwrap();
    let parsed = ParsedJoinToken::parse_encoded(encoded, false).unwrap();
    assert_eq!(parsed.payload.server_url, "https://cells.example.com:8443");
    assert_eq!(parsed.payload.region, "us-east");
    assert_eq!(parsed.payload.pool, "general");
    assert!(parsed.payload.single_use);
    assert_eq!(parsed.payload.issued_at, SAMPLE_NOW);
    assert_eq!(parsed.payload.expires_at, SAMPLE_NOW + 1800);

    // Valid inside window.
    assert!(parsed.verify_all(&key_bytes, SAMPLE_NOW + 60).is_ok());
    // Rejected at exact expiry and after expiry.
    assert!(parsed.verify_expiry(SAMPLE_NOW + 1800).is_err());
    assert!(parsed.verify_all(&key_bytes, SAMPLE_NOW + 1801).is_err());
    // Rejected with wrong signing key.
    assert!(parsed.verify_hmac(&[0u8; 32]).is_err());

    // Verify join_command is directly usable.
    let join_cmd = result["join_command"].as_str().unwrap();
    assert!(
        join_cmd.starts_with("cells-ctl join --server https://cells.example.com:8443 --token ")
    );
    assert!(join_cmd.contains(encoded));
    assert!(join_cmd.ends_with("--region us-east --pool general"));

    // Verify systemd unit security hardening.
    let ctrl_unit = fs::read_to_string(out.join("systemd/cells-controller.service")).unwrap();
    assert!(ctrl_unit.contains("CELLS_TLS_KEY_EXCHANGE=X25519MLKEM768"));
    assert!(ctrl_unit.contains("NoNewPrivileges=yes"));
    assert!(ctrl_unit.contains("UMask=0077"));
    let portal_unit = fs::read_to_string(out.join("systemd/cells-portal.service")).unwrap();
    assert!(portal_unit.contains("CELLS_PORTAL_URL=https://portal.cells.example.com"));

    // Refuses to overwrite an already initialized directory.
    let second = execute_init(&cfg, SAMPLE_NOW + 10).unwrap_err();
    assert_eq!(second["error"], "output_already_initialized");
}

#[test]
fn init_k8s_generates_helm_values_and_manifests_with_private_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = InitConfig {
        output: tmp.path().to_path_buf(),
        domain: "k8s.cells.internal".into(),
        region: "eu-west".into(),
        pool: "gpu-pool".into(),
        mode: BootstrapMode::K8s,
        token_ttl: 3600,
    };

    let result = execute_init(&cfg, SAMPLE_NOW).unwrap();
    assert_eq!(result["mode"], "k8s");
    assert!(!tmp.path().join("systemd").exists());
    assert_eq!(
        fs::metadata(tmp.path().join("k8s"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for rel in [
        "bootstrap.json",
        "join-token.json",
        "k8s/values.yaml",
        "k8s/manifests.yaml",
    ] {
        let p = tmp.path().join(rel);
        assert!(p.is_file(), "missing {rel}");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let values = fs::read_to_string(tmp.path().join("k8s/values.yaml")).unwrap();
    assert!(values.contains("keyExchange: \"X25519MLKEM768\""));
    assert!(values.contains("domain: \"k8s.cells.internal\""));
    assert!(values.contains("runAsNonRoot: true"));

    let manifests = fs::read_to_string(tmp.path().join("k8s/manifests.yaml")).unwrap();
    assert!(manifests.contains("kind: Namespace"));
    assert!(manifests.contains("kind: Deployment"));
    assert!(manifests.contains("name: cells-controller"));
    assert!(manifests.contains("name: cells-portal"));
    assert!(manifests.contains("CELLS_TLS_KEY_EXCHANGE: \"X25519MLKEM768\""));
    assert!(manifests.contains("readOnlyRootFilesystem: true"));
}

#[test]
fn init_rejects_world_writable_and_unsafe_paths() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Existing world-writable directory.
    let ww = tmp.path().join("world-writable");
    fs::create_dir(&ww).unwrap();
    fs::set_permissions(&ww, fs::Permissions::from_mode(0o777)).unwrap();
    let cfg = InitConfig {
        output: ww.clone(),
        domain: "cells.example.com".into(),
        region: "us-east".into(),
        pool: "general".into(),
        mode: BootstrapMode::Systemd,
        token_ttl: 3600,
    };
    assert_eq!(
        execute_init(&cfg, SAMPLE_NOW).unwrap_err()["error"],
        "world_writable_output_path"
    );

    // 2. Non-existent child under non-sticky world-writable parent.
    let child_under_ww = ww.join("nested");
    let cfg_nested = InitConfig {
        output: child_under_ww,
        ..cfg.clone()
    };
    assert_eq!(
        execute_init(&cfg_nested, SAMPLE_NOW).unwrap_err()["error"],
        "world_writable_parent_path"
    );

    // 3. Symlink output path.
    let real = tmp.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = tmp.path().join("link");
    symlink(&real, &link).unwrap();
    let cfg_link = InitConfig {
        output: link,
        ..cfg.clone()
    };
    assert_eq!(
        execute_init(&cfg_link, SAMPLE_NOW).unwrap_err()["error"],
        "unsafe_output_path"
    );

    // 4. Parent traversal and forbidden system roots.
    for bad in ["/tmp", "/etc", "/", "../escape"] {
        let cfg_bad = InitConfig {
            output: bad.into(),
            ..cfg.clone()
        };
        assert_eq!(
            execute_init(&cfg_bad, SAMPLE_NOW).unwrap_err()["error"],
            "unsafe_output_path",
            "expected unsafe_output_path for {bad}"
        );
    }
}

#[test]
fn token_parser_rejects_tampering_expiry_and_malformed_inputs() {
    let (encoded, key) =
        mint_sample_token("https://cells.example.com:8443", false, SAMPLE_NOW, 600);
    let parsed = ParsedJoinToken::parse_encoded(&encoded, false).unwrap();
    assert!(parsed.verify_all(&key, SAMPLE_NOW + 100).is_ok());

    // Tamper with a single character in signature -> HMAC fails.
    let mut tampered = encoded.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let parsed_tampered = ParsedJoinToken::parse_encoded(&tampered, false).unwrap();
    assert!(parsed_tampered.verify_hmac(&key).is_err());

    // Expired token -> verify_expiry fails.
    assert!(parsed.verify_expiry(SAMPLE_NOW + 600).is_err());
    // Issued far in the future -> verify_expiry fails.
    assert!(parsed.verify_expiry(SAMPLE_NOW - 1000).is_err());

    // Malformed tokens.
    for bad in [
        "",
        "not-a-token",
        "cells_jt_v2.abc.def",
        "cells_jt_v1.abc.def.extra",
        "cells_jt_v1.!!!.!!!",
        "cells_jt_v1.e30.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert!(
            ParsedJoinToken::parse_encoded(bad, false).is_err(),
            "expected parse error for {bad}"
        );
    }

    // Extra unexpected JSON field in payload must be rejected.
    let extra_payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "token_id": "jt_0123456789abcdef0123456789abcdef",
            "server_url": "https://cells.example.com:8443",
            "region": "us-east",
            "pool": "general",
            "issued_at": SAMPLE_NOW,
            "expires_at": SAMPLE_NOW + 600,
            "single_use": true,
            "fingerprint": SAMPLE_FP,
            "extra": "nope"
        }))
        .unwrap(),
    );
    let fake_sig = URL_SAFE_NO_PAD.encode([1u8; 32]);
    assert!(
        ParsedJoinToken::parse_encoded(&format!("cells_jt_v1.{extra_payload}.{fake_sig}"), false)
            .is_err()
    );
}

#[test]
fn join_supports_kvm_only_containerd_only_and_dual_runtime() {
    let (token, _) = mint_sample_token("https://cells.example.com:8443", false, SAMPLE_NOW, 3600);
    let wg_key = B64_STD.encode([7u8; 32]);

    // 1. KVM-only: dry-run writes nothing, non-dry-run writes 0600 files with microvm capability.
    let tmp_kvm = tempfile::tempdir().unwrap();
    let dry_cfg = JoinConfig {
        server: "https://cells.example.com:8443".into(),
        token: token.clone(),
        region: "us-east".into(),
        pool: "general".into(),
        zone: "a".into(),
        hostname: Some("worker-kvm".into()),
        wireguard_pubkey: None,
        wg_endpoint: None,
        public_key_b64: None,
        enroll_cert: None,
        enroll_key: None,
        enroll_cacert: None,
        enroll: false,
        output: Some(tmp_kvm.path().join("out")),
        dry_run: true,
        allow_insecure_local: false,
    };
    let dry_res = execute_join(&dry_cfg, &MockProbe(obs_kvm_only()), SAMPLE_NOW + 10).unwrap();
    assert_eq!(dry_res["status"], "dry_run");
    assert_eq!(
        dry_res["enrollment_request"]["capabilities"],
        serde_json::json!(["microvm"])
    );
    assert_eq!(dry_res["written_files"], serde_json::json!([]));
    assert!(!tmp_kvm.path().join("out").exists());

    let write_kvm = JoinConfig {
        dry_run: false,
        ..dry_cfg
    };
    let res_kvm = execute_join(&write_kvm, &MockProbe(obs_kvm_only()), SAMPLE_NOW + 10).unwrap();
    assert_eq!(res_kvm["status"], "pending_approval");
    assert_eq!(
        res_kvm["approval_endpoint"],
        "POST /v1/admin/hosts/worker-kvm/approve"
    );
    let out_kvm = tmp_kvm.path().join("out");
    assert_eq!(
        fs::metadata(&out_kvm).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(out_kvm.join("worker.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(out_kvm.join("systemd/cells-worker.service"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let kvm_unit = fs::read_to_string(out_kvm.join("systemd/cells-worker.service")).unwrap();
    assert!(kvm_unit.contains("DeviceAllow=/dev/kvm rw"));
    assert!(kvm_unit.contains("CELLS_CAPABILITIES=microvm"));

    // 2. Containerd-only: produces container capability and PrivateDevices=yes.
    let tmp_ctd = tempfile::tempdir().unwrap();
    let cfg_ctd = JoinConfig {
        server: "https://cells.example.com:8443".into(),
        token: token.clone(),
        region: "us-east".into(),
        pool: "general".into(),
        zone: "b".into(),
        hostname: Some("worker-ctd".into()),
        wireguard_pubkey: None,
        wg_endpoint: None,
        public_key_b64: None,
        enroll_cert: None,
        enroll_key: None,
        enroll_cacert: None,
        enroll: false,
        output: Some(tmp_ctd.path().to_path_buf()),
        dry_run: false,
        allow_insecure_local: false,
    };
    let res_ctd =
        execute_join(&cfg_ctd, &MockProbe(obs_containerd_only()), SAMPLE_NOW + 10).unwrap();
    assert_eq!(
        res_ctd["enrollment_request"]["capabilities"],
        serde_json::json!(["container"])
    );
    let ctd_unit = fs::read_to_string(tmp_ctd.path().join("systemd/cells-worker.service")).unwrap();
    assert!(ctd_unit.contains("PrivateDevices=yes"));
    assert!(ctd_unit.contains("CELLS_CAPABILITIES=container"));

    // 3. Dual-runtime with arm64 normalization and WireGuard pubkey.
    let tmp_dual = tempfile::tempdir().unwrap();
    let mut dual_arm = obs_dual();
    dual_arm.arch = "aarch64".into();
    let cfg_dual = JoinConfig {
        server: "https://cells.example.com:8443".into(),
        token,
        region: "us-east".into(),
        pool: "general".into(),
        zone: "c".into(),
        hostname: Some("worker-dual".into()),
        wireguard_pubkey: Some(wg_key.clone()),
        wg_endpoint: None,
        public_key_b64: None,
        enroll_cert: None,
        enroll_key: None,
        enroll_cacert: None,
        enroll: false,
        output: Some(tmp_dual.path().to_path_buf()),
        dry_run: false,
        allow_insecure_local: false,
    };
    let res_dual = execute_join(&cfg_dual, &MockProbe(dual_arm), SAMPLE_NOW + 10).unwrap();
    let req = &res_dual["enrollment_request"];
    assert_eq!(req["host"], "worker-dual");
    assert_eq!(req["region"], "us-east");
    assert_eq!(req["zone"], "c");
    assert_eq!(req["pool"], "general");
    assert_eq!(req["arch"], "arm64");
    assert_eq!(
        req["capabilities"],
        serde_json::json!(["microvm", "container"])
    );
    assert_eq!(req["wireguard_pubkey"], wg_key);
    assert_eq!(req["token_id"], "jt_0123456789abcdef0123456789abcdef");

    let worker_doc: Value =
        serde_json::from_slice(&fs::read(tmp_dual.path().join("worker.json")).unwrap()).unwrap();
    assert_eq!(worker_doc["approval_state"], "pending_approval");
    assert_eq!(
        worker_doc["approval_endpoint"],
        "POST /v1/admin/hosts/worker-dual/approve"
    );
    assert_eq!(worker_doc["ca_fingerprint"], SAMPLE_FP);
}

#[test]
fn join_fails_when_preflight_requirements_are_unmet() {
    let (token, _) = mint_sample_token("https://cells.example.com:8443", false, SAMPLE_NOW, 3600);
    let tmp = tempfile::tempdir().unwrap();
    let base_cfg = JoinConfig {
        server: "https://cells.example.com:8443".into(),
        token,
        region: "us-east".into(),
        pool: "general".into(),
        zone: "a".into(),
        hostname: Some("worker-bad".into()),
        wireguard_pubkey: None,
        wg_endpoint: None,
        public_key_b64: None,
        enroll_cert: None,
        enroll_key: None,
        enroll_cacert: None,
        enroll: false,
        output: Some(tmp.path().join("should-not-exist")),
        dry_run: false,
        allow_insecure_local: false,
    };

    // No runtime at all.
    let err_none =
        execute_join(&base_cfg, &MockProbe(obs_no_runtime()), SAMPLE_NOW + 10).unwrap_err();
    assert_eq!(err_none["error"], "preflight_failed");
    assert_eq!(err_none["preflight"]["ready"], false);
    assert!(!tmp.path().join("should-not-exist").exists());

    // KVM without firecracker.
    let mut kvm_no_fc = obs_kvm_only();
    kvm_no_fc.firecracker_available = false;
    assert_eq!(
        execute_join(&base_cfg, &MockProbe(kvm_no_fc), SAMPLE_NOW + 10).unwrap_err()["error"],
        "preflight_failed"
    );

    // containerd + runc without cgroup v2.
    let mut ctd_no_cg2 = obs_containerd_only();
    ctd_no_cg2.cgroup_v2 = false;
    assert_eq!(
        execute_join(&base_cfg, &MockProbe(ctd_no_cg2), SAMPLE_NOW + 10).unwrap_err()["error"],
        "preflight_failed"
    );

    // Insufficient disk space.
    let mut low_disk = obs_dual();
    low_disk.available_disk_gib = 4;
    let err_disk = execute_join(&base_cfg, &MockProbe(low_disk), SAMPLE_NOW + 10).unwrap_err();
    assert_eq!(err_disk["error"], "preflight_failed");
    assert_eq!(err_disk["preflight"]["ready"], false);

    // Unsupported OS / arch.
    let mut bad_os = obs_dual();
    bad_os.os = "darwin".into();
    assert!(!PreflightReport::evaluate(bad_os).ready);

    let mut bad_arch = obs_dual();
    bad_arch.arch = "riscv64".into();
    assert!(!PreflightReport::evaluate(bad_arch).ready);
}

#[test]
fn join_rejects_invalid_urls_expired_tokens_and_mismatches() {
    let (https_token, _) =
        mint_sample_token("https://cells.example.com:8443", false, SAMPLE_NOW, 600);
    let (local_token, _) = mint_sample_token("http://127.0.0.1:8443", true, SAMPLE_NOW, 600);
    let probe = MockProbe(obs_dual());

    let make_cfg = |server: &str, token: &str, allow_local: bool| JoinConfig {
        server: server.into(),
        token: token.into(),
        region: "us-east".into(),
        pool: "general".into(),
        zone: "a".into(),
        hostname: Some("worker-01".into()),
        wireguard_pubkey: None,
        wg_endpoint: None,
        public_key_b64: None,
        enroll_cert: None,
        enroll_key: None,
        enroll_cacert: None,
        enroll: false,
        output: None,
        dry_run: true,
        allow_insecure_local: allow_local,
    };

    // Plaintext remote HTTP refused even with --allow-insecure-local.
    assert_eq!(
        execute_join(
            &make_cfg("http://cells.example.com:8443", &https_token, false),
            &probe,
            SAMPLE_NOW + 10
        )
        .unwrap_err()["error"],
        "invalid_server_url"
    );
    assert_eq!(
        execute_join(
            &make_cfg("http://cells.example.com:8443", &https_token, true),
            &probe,
            SAMPLE_NOW + 10
        )
        .unwrap_err()["error"],
        "invalid_server_url"
    );

    // Plaintext localhost refused without flag, accepted with flag.
    assert_eq!(
        execute_join(
            &make_cfg("http://127.0.0.1:8443", &local_token, false),
            &probe,
            SAMPLE_NOW + 10
        )
        .unwrap_err()["error"],
        "invalid_server_url"
    );
    assert_eq!(
        execute_join(
            &make_cfg("http://127.0.0.1:8443", &local_token, true),
            &probe,
            SAMPLE_NOW + 10
        )
        .unwrap()["status"],
        "dry_run"
    );

    // Expired token rejected.
    assert_eq!(
        execute_join(
            &make_cfg("https://cells.example.com:8443", &https_token, false),
            &probe,
            SAMPLE_NOW + 600
        )
        .unwrap_err()["error"],
        "expired_join_token"
    );

    // Server mismatch rejected.
    assert_eq!(
        execute_join(
            &make_cfg("https://other.example.com:8443", &https_token, false),
            &probe,
            SAMPLE_NOW + 10
        )
        .unwrap_err()["error"],
        "token_server_mismatch"
    );

    // Region mismatch rejected.
    let mut bad_region = make_cfg("https://cells.example.com:8443", &https_token, false);
    bad_region.region = "eu-west".into();
    assert_eq!(
        execute_join(&bad_region, &probe, SAMPLE_NOW + 10).unwrap_err()["error"],
        "token_region_mismatch"
    );

    // Pool mismatch rejected.
    let mut bad_pool = make_cfg("https://cells.example.com:8443", &https_token, false);
    bad_pool.pool = "other".into();
    assert_eq!(
        execute_join(&bad_pool, &probe, SAMPLE_NOW + 10).unwrap_err()["error"],
        "token_pool_mismatch"
    );
}

#[test]
fn validators_and_parsers_handle_edge_cases() {
    assert!(validate_domain("cells.example.com").is_ok());
    for bad in [
        "",
        "localhost",
        "UPPER.example.com",
        "https://cells.example.com",
        "-bad.example.com",
        "bad-.example.com",
        "a..b.com",
        "127.0.0.1",
        "cells.example.com/path",
    ] {
        assert!(
            validate_domain(bad).is_err(),
            "expected invalid domain: {bad}"
        );
    }

    assert_eq!(
        validate_server_url("https://cells.example.com:8443/", false).unwrap(),
        "https://cells.example.com:8443"
    );
    assert_eq!(
        validate_server_url("http://localhost:8080", true).unwrap(),
        "http://localhost:8080"
    );
    assert_eq!(
        validate_server_url("http://[::1]:8080", true).unwrap(),
        "http://[::1]:8080"
    );
    for bad in [
        "ftp://cells.example.com",
        "https://user:pass@cells.example.com",
        "https://cells.example.com?a=1",
        "https://cells.example.com#frag",
        "https://cells.example.com:0",
        "https://cells.example.com:99999",
    ] {
        assert!(
            validate_server_url(bad, true).is_err(),
            "expected bad URL: {bad}"
        );
    }

    assert!(validate_wireguard_pubkey(&B64_STD.encode([1u8; 32])).is_ok());
    assert!(validate_wireguard_pubkey("not-base64").is_err());
    assert!(validate_wireguard_pubkey(&B64_STD.encode([1u8; 16])).is_err());

    let df_out = "Filesystem     1024-blocks      Used Available Capacity Mounted on\n/dev/nvme0n1p1   104857600  20971520  83886080      20% /\n";
    assert_eq!(parse_df_available_gib(df_out), Some(80));
    assert_eq!(parse_df_available_gib("invalid"), None);

    // Arg parser smoke checks.
    let init_args: Vec<OsString> = [
        "--output",
        "/tmp/x",
        "--domain",
        "cells.example.com",
        "--region",
        "us-east",
        "--pool",
        "dev",
        "--mode",
        "k8s",
        "--token-ttl",
        "900",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let parsed_init = parse_init_args(&init_args).unwrap();
    assert_eq!(parsed_init.mode, BootstrapMode::K8s);
    assert_eq!(parsed_init.token_ttl, 900);

    let join_args: Vec<OsString> = [
        "--server",
        "https://cells.example.com:8443",
        "--token",
        "tok",
        "--region",
        "us-east",
        "--pool",
        "dev",
        "--dry-run",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let parsed_join = parse_join_args(&join_args).unwrap();
    assert!(parsed_join.dry_run);
    assert!(!parsed_join.enroll);
    assert!(!parsed_join.allow_insecure_local);
}

struct MockEnrollTransport {
    recorded: std::sync::Mutex<Option<(String, Value)>>,
}

impl EnrollTransport for MockEnrollTransport {
    fn post_enroll(
        &self,
        _cfg: &JoinConfig,
        server_url: &str,
        payload: &Value,
    ) -> Result<Value, Value> {
        *self.recorded.lock().unwrap() = Some((server_url.to_owned(), payload.clone()));
        Ok(serde_json::json!({
            "host": payload["host"],
            "state": "pending",
        }))
    }
}

#[test]
fn join_enroll_flags_dynamic_token_and_curl_safety() {
    let dynamic_token = format!("cells_jt_v1.{}", "a".repeat(64));
    assert!(is_dynamic_join_token(&dynamic_token));
    assert!(!is_dynamic_join_token("cells_jt_v1.short"));

    let wg_key = B64_STD.encode([5u8; 32]);
    let pub_b64 = B64_STD.encode(b"worker-ed25519-spki-public-key");
    assert!(validate_wg_endpoint("10.10.10.21:51820").is_ok());
    assert!(validate_wg_endpoint("bad:0").is_err());
    assert!(validate_public_key_b64(&pub_b64).is_ok());
    assert!(validate_public_key_b64("").is_err());

    let args: Vec<OsString> = [
        "--server",
        "https://cells.example.com:8443",
        "--token",
        &dynamic_token,
        "--region",
        "homelab",
        "--zone",
        "lan",
        "--pool",
        "coders",
        "--hostname",
        "worker-enroll-01",
        "--wireguard-pubkey",
        &wg_key,
        "--wg-endpoint",
        "10.10.10.21:51820",
        "--public-key-b64",
        &pub_b64,
        "--enroll",
        "--enroll-cert",
        "/etc/bitop-cells/client.crt",
        "--enroll-key",
        "/etc/bitop-cells/client.key",
        "--enroll-cacert",
        "/etc/bitop-cells/ca.crt",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let mut cfg = parse_join_args(&args).unwrap();
    assert!(cfg.enroll);
    assert_eq!(cfg.wg_endpoint.as_deref(), Some("10.10.10.21:51820"));
    assert_eq!(cfg.public_key_b64.as_deref(), Some(pub_b64.as_str()));

    // Unpaired --enroll-cert without --enroll-key must fail.
    let bad_tls_args: Vec<OsString> = [
        "--server",
        "https://cells.example.com:8443",
        "--token",
        &dynamic_token,
        "--region",
        "homelab",
        "--pool",
        "coders",
        "--enroll",
        "--enroll-cert",
        "/etc/bitop-cells/client.crt",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    assert_eq!(
        parse_join_args(&bad_tls_args).unwrap_err()["error"],
        "invalid_enroll_tls"
    );

    // Verify curl argv never contains plaintext join token and pins TLS 1.3.
    let curl_args = build_curl_enroll_args(&cfg, "https://cells.example.com:8443").unwrap();
    let joined: Vec<String> = curl_args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert!(joined.contains(&"--tlsv1.3".to_owned()));
    assert!(joined.contains(&"@-".to_owned()));
    assert!(joined.iter().all(|arg| !arg.contains(&dynamic_token)));

    // Execute enrollment with injectable mock transport.
    let tmp = tempfile::tempdir().unwrap();
    cfg.output = Some(tmp.path().join("worker"));
    let transport = MockEnrollTransport {
        recorded: std::sync::Mutex::new(None),
    };
    let result =
        execute_join_with_transport(&cfg, &MockProbe(obs_dual()), &transport, SAMPLE_NOW).unwrap();
    assert_eq!(result["status"], "enrolled_pending_approval");
    assert_eq!(result["enroll_response"]["state"], "pending");

    let (recorded_server, payload) = transport.recorded.lock().unwrap().clone().unwrap();
    assert_eq!(recorded_server, "https://cells.example.com:8443");
    assert_eq!(payload["token"], dynamic_token);
    assert_eq!(payload["host"], "worker-enroll-01");
    assert_eq!(payload["wg_public_key"], wg_key);
    assert_eq!(payload["wg_endpoint"], "10.10.10.21:51820");
    assert_eq!(payload["public_key_b64"], pub_b64);

    // Plaintext token must never be persisted to worker.json.
    let worker_json_text = fs::read_to_string(tmp.path().join("worker/worker.json")).unwrap();
    assert!(!worker_json_text.contains(&dynamic_token));
}

#[test]
fn install_worker_script_passes_bash_syntax_and_hardening_checks() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/install-worker.sh");
    assert!(script.is_file(), "missing {}", script.display());

    let out = std::process::Command::new("bash")
        .arg("-n")
        .arg(&script)
        .output()
        .expect("bash must be available to validate install-worker.sh");
    assert!(
        out.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = fs::read_to_string(&script).unwrap();
    assert!(text.contains("set -euo pipefail"));
    assert!(text.contains("umask 077"));
    assert!(text.contains("/dev/kvm"));
    assert!(text.contains("containerd"));
    assert!(text.contains("cgroup.controllers"));
    assert!(text.contains("SHA256SUMS"));
    assert!(text.contains("--enroll"));
    assert!(text.contains("cells-worker.service"));
}
