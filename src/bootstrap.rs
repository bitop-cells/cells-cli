//! Self-hosted control-plane bootstrap (`init`) and worker enrollment (`join`).
//!
//! Offline commands: they require no pre-existing controller link or SSH host
//! configuration, enforce owner-only file permissions (0700/0600), and fail
//! closed on unsafe paths, plaintext non-local URLs, invalid/expired tokens,
//! or unmet worker preflight requirements.

pub mod preflight;
pub mod templates;
pub mod token;

#[cfg(test)]
mod tests;

use base64::{Engine, engine::general_purpose::STANDARD as B64_STD};
use cells_core::compute::label;
use preflight::{PreflightProbe, PreflightReport, SystemProbe};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use token::{DEFAULT_TOKEN_TTL_SECS, JoinToken, ParsedJoinToken, hex_encode, random_bytes};

type Result<T> = std::result::Result<T, Value>;

fn err(code: &str, detail: impl Into<String>) -> Value {
    json!({"error": code, "detail": detail.into()})
}

fn epoch() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| err("clock_error", "system clock precedes UNIX_EPOCH"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapMode {
    Systemd,
    K8s,
}

impl BootstrapMode {
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s {
            "systemd" => Ok(Self::Systemd),
            "k8s" => Ok(Self::K8s),
            _ => Err("mode must be 'systemd' or 'k8s'".into()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::K8s => "k8s",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitConfig {
    pub output: PathBuf,
    pub domain: String,
    pub region: String,
    pub pool: String,
    pub mode: BootstrapMode,
    pub token_ttl: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinConfig {
    pub server: String,
    pub token: String,
    pub region: String,
    pub pool: String,
    pub zone: String,
    pub hostname: Option<String>,
    pub wireguard_pubkey: Option<String>,
    pub wg_endpoint: Option<String>,
    pub public_key_b64: Option<String>,
    pub enroll_cert: Option<PathBuf>,
    pub enroll_key: Option<PathBuf>,
    pub enroll_cacert: Option<PathBuf>,
    pub enroll: bool,
    pub output: Option<PathBuf>,
    pub dry_run: bool,
    pub allow_insecure_local: bool,
}

pub trait EnrollTransport {
    fn post_enroll(&self, cfg: &JoinConfig, server_url: &str, payload: &Value) -> Result<Value>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CurlEnrollTransport;

fn curl_binary() -> Option<&'static str> {
    ["/usr/bin/curl", "/bin/curl", "/usr/local/bin/curl"]
        .into_iter()
        .find(|&p| Path::new(p).is_file())
}

pub fn build_curl_enroll_args(cfg: &JoinConfig, server_url: &str) -> Result<Vec<OsString>> {
    let endpoint = format!("{}/v1/admin/hosts/enroll", server_url.trim_end_matches('/'));
    let mut args: Vec<OsString> = vec![
        "-fsS".into(),
        "-X".into(),
        "POST".into(),
        "-H".into(),
        "Content-Type: application/json".into(),
        "--max-time".into(),
        "15".into(),
        "--data-binary".into(),
        "@-".into(),
    ];
    if !(cfg.allow_insecure_local && server_url.starts_with("http://")) {
        args.push("--proto".into());
        args.push("=https".into());
        args.push("--tlsv1.3".into());
    }
    if let Some(ca) = &cfg.enroll_cacert {
        args.push("--cacert".into());
        args.push(ca.as_os_str().to_owned());
    }
    if let (Some(cert), Some(key)) = (&cfg.enroll_cert, &cfg.enroll_key) {
        args.push("--cert".into());
        args.push(cert.as_os_str().to_owned());
        args.push("--key".into());
        args.push(key.as_os_str().to_owned());
    }
    args.push("--".into());
    args.push(endpoint.into());
    Ok(args)
}

impl EnrollTransport for CurlEnrollTransport {
    fn post_enroll(&self, cfg: &JoinConfig, server_url: &str, payload: &Value) -> Result<Value> {
        let curl = curl_binary()
            .ok_or_else(|| err("enroll_transport_missing", "curl binary not found on host"))?;
        let args = build_curl_enroll_args(cfg, server_url)?;
        let body =
            serde_json::to_vec(payload).map_err(|e| err("serialization_error", e.to_string()))?;

        let mut child = Command::new(curl)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| err("enroll_request_failed", format!("cannot spawn curl: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&body)
                .map_err(|e| err("enroll_request_failed", format!("cannot write body: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| err("enroll_request_failed", format!("curl wait failed: {e}")))?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(err(
                "enroll_request_failed",
                if detail.is_empty() {
                    "enrollment HTTP request failed".to_owned()
                } else {
                    detail
                },
            ));
        }
        serde_json::from_slice(&out.stdout).map_err(|_| {
            err(
                "enroll_invalid_response",
                "controller returned non-JSON body",
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostJoinRequest {
    pub host: String,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub arch: String,
    pub capabilities: Vec<String>,
    pub preflight: PreflightReport,
    pub wireguard_pubkey: Option<String>,
    pub token_id: String,
}

impl HostJoinRequest {
    pub fn to_json(&self) -> Value {
        json!({
            "host": self.host,
            "region": self.region,
            "zone": self.zone,
            "pool": self.pool,
            "arch": self.arch,
            "capabilities": self.capabilities,
            "preflight": self.preflight.to_json(),
            "wireguard_pubkey": self.wireguard_pubkey,
            "token_id": self.token_id,
        })
    }
}

pub fn validate_domain(domain: &str) -> std::result::Result<String, String> {
    if domain.is_empty() || domain.len() > 253 {
        return Err("domain must be 1..=253 ASCII characters".into());
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err("domain must not have leading, trailing, or empty labels".into());
    }
    if domain
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("domain contains whitespace or control characters".into());
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("domain must be a fully qualified name with at least two labels".into());
    }
    for part in &labels {
        if part.is_empty()
            || part.len() > 63
            || part.starts_with('-')
            || part.ends_with('-')
            || !part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("invalid DNS label '{part}' in domain"));
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("domain TLD must not be all-numeric".into());
    }
    Ok(domain.to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

fn valid_url_host(host: &str) -> bool {
    if host == "localhost" || host == "[::1]" {
        return true;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    validate_domain(host).is_ok()
}

pub fn validate_server_url(
    raw: &str,
    allow_insecure_local: bool,
) -> std::result::Result<String, String> {
    if raw.is_empty() || raw.len() > 512 {
        return Err("server URL must be 1..=512 characters".into());
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("server URL contains whitespace or control characters".into());
    }
    if raw.contains('@') || raw.contains('?') || raw.contains('#') {
        return Err("server URL must not contain credentials, query, or fragment".into());
    }

    let (scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(
            "server URL must use https:// (or http:// with --allow-insecure-local for localhost)"
                .into(),
        );
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("server URL is missing host".into());
    }

    let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| "malformed IPv6 bracket in server URL".to_string())?;
        let host = &authority[..=close + 1];
        let tail = &authority[close + 2..];
        if tail.is_empty() {
            (host, None)
        } else if let Some(port) = tail.strip_prefix(':') {
            (host, Some(port))
        } else {
            return Err("invalid authority after IPv6 address".into());
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("unbracketed IPv6 address in server URL".into());
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    if !valid_url_host(host) {
        return Err(format!("invalid host '{host}' in server URL"));
    }

    if let Some(port_str) = port_opt {
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port '{port_str}' in server URL"))?;
        if port == 0 {
            return Err("server URL port must be 1..=65535".into());
        }
    }

    if scheme == "http" {
        if !allow_insecure_local {
            return Err(
                "plaintext http:// server URL refused; use https:// (or pass --allow-insecure-local for localhost testing)".into(),
            );
        }
        if !is_loopback_host(host) {
            return Err(
                "--allow-insecure-local only permits loopback hosts (localhost, 127.0.0.1, [::1])"
                    .into(),
            );
        }
    }

    if !path.is_empty() && path != "/" {
        if path.contains("..") || path.contains("//") {
            return Err("server URL path must not contain traversal or empty segments".into());
        }
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return Err("server URL path contains unsupported characters".into());
        }
    }

    let normalized_path = path.trim_end_matches('/');
    Ok(format!("{scheme}://{authority}{normalized_path}"))
}

pub fn validate_wireguard_pubkey(raw: &str) -> std::result::Result<String, String> {
    if raw.len() != 44 {
        return Err("wireguard_pubkey must be a 44-character standard base64 32-byte key".into());
    }
    let decoded = B64_STD
        .decode(raw)
        .map_err(|_| "wireguard_pubkey is not valid base64".to_string())?;
    if decoded.len() != 32 || B64_STD.encode(&decoded) != raw {
        return Err("wireguard_pubkey must decode canonically to 32 bytes".into());
    }
    Ok(raw.to_owned())
}

pub fn validate_wg_endpoint(ep: &str) -> std::result::Result<String, String> {
    if ep.len() < 3 || ep.len() > 260 || ep.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("wg_endpoint must be host:port without whitespace".into());
    }
    let (host, port_str) = if let Some(rest) = ep.strip_prefix('[') {
        let (v6, port) = rest
            .split_once("]:")
            .ok_or_else(|| "malformed IPv6 bracket in wg_endpoint".to_string())?;
        if v6.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 address in wg_endpoint".into());
        }
        (v6, port)
    } else {
        let (h, port) = ep
            .rsplit_once(':')
            .ok_or_else(|| "wg_endpoint must be formatted as host:port".to_string())?;
        let is_v4 = h.parse::<Ipv4Addr>().is_ok_and(|ip| ip.to_string() == h);
        let is_dns = !h.is_empty()
            && h.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !is_v4 && !is_dns {
            return Err("invalid host in wg_endpoint".into());
        }
        (h, port)
    };
    if host.is_empty()
        || !port_str
            .parse::<u16>()
            .ok()
            .is_some_and(|p| p > 0 && p.to_string() == port_str)
    {
        return Err("wg_endpoint port must be 1..=65535".into());
    }
    Ok(ep.to_owned())
}

pub fn validate_public_key_b64(raw: &str) -> std::result::Result<String, String> {
    if raw.is_empty() || raw.len() > 4096 || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("public_key_b64 must be non-empty base64 (<= 4096 bytes)".into());
    }
    let decoded = B64_STD
        .decode(raw)
        .map_err(|_| "public_key_b64 is not valid standard base64".to_string())?;
    if decoded.is_empty() {
        return Err("public_key_b64 decoded to empty bytes".into());
    }
    Ok(raw.to_owned())
}

pub fn is_dynamic_join_token(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("cells_jt_v1.") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn validate_cert_file_arg(path: &Path, flag: &str) -> Result<()> {
    let raw = path
        .to_str()
        .ok_or_else(|| err("invalid_argument", format!("{flag} must be valid UTF-8")))?;
    if raw.is_empty()
        || raw.contains('\0')
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(err(
            "invalid_argument",
            format!("{flag} must be a valid path without parent traversal"),
        ));
    }
    Ok(())
}

const FORBIDDEN_DIRS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin",
    "/sys", "/tmp", "/usr", "/var", "/var/tmp",
];

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            out.push(comp.as_os_str());
        }
    }
    out
}

pub fn validate_output_path(path: &Path, sentinel_file: &str) -> Result<()> {
    let raw = path
        .to_str()
        .ok_or_else(|| err("invalid_output_path", "output path must be valid UTF-8"))?;
    if raw.is_empty() || raw.contains('\0') {
        return Err(err("invalid_output_path", "output path must not be empty"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(err(
            "unsafe_output_path",
            "output path must not contain '..' parent traversal",
        ));
    }

    let normalized = normalize_lexical(path);
    if let Some(norm_str) = normalized.to_str()
        && FORBIDDEN_DIRS.contains(&norm_str)
    {
        return Err(err(
            "unsafe_output_path",
            format!("refusing to use system or shared directory '{norm_str}' directly as output"),
        ));
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(err(
                    "unsafe_output_path",
                    "output path must not be a symbolic link",
                ));
            }
            if !meta.is_dir() {
                return Err(err(
                    "invalid_output_path",
                    "output path already exists and is not a directory",
                ));
            }
            let mode = meta.permissions().mode();
            if mode & 0o002 != 0 {
                return Err(err(
                    "world_writable_output_path",
                    "refusing to write secrets to a world-writable output directory",
                ));
            }
            if path.join(sentinel_file).exists() {
                return Err(err(
                    "output_already_initialized",
                    format!(
                        "output directory already contains '{sentinel_file}'; refusing to overwrite"
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let abs = if path.is_absolute() {
                normalized
            } else {
                env::current_dir()
                    .map(|cwd| cwd.join(&normalized))
                    .unwrap_or(normalized)
            };
            let mut ancestor = abs.parent();
            while let Some(dir) = ancestor {
                if let Ok(meta) = fs::metadata(dir) {
                    let mode = meta.permissions().mode();
                    // Allow sticky shared dirs like /tmp (01777) as an ancestor,
                    // but refuse non-sticky world-writable ancestors.
                    if (mode & 0o002 != 0) && (mode & 0o1000 == 0) {
                        return Err(err(
                            "world_writable_parent_path",
                            format!(
                                "refusing to create output beneath world-writable directory '{}'",
                                dir.display()
                            ),
                        ));
                    }
                    break;
                }
                ancestor = dir.parent();
            }
        }
        Err(e) => {
            return Err(err(
                "invalid_output_path",
                format!("cannot inspect output path: {e}"),
            ));
        }
    }

    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err(
                    "unsafe_output_path",
                    format!("'{}' is not a regular directory", path.display()),
                ));
            }
            if meta.permissions().mode() & 0o002 != 0 {
                return Err(err(
                    "world_writable_output_path",
                    format!("refusing world-writable directory '{}'", path.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|err_io| err("io_error", format!("cannot create directory: {err_io}")))?;
        }
        Err(e) => {
            return Err(err(
                "io_error",
                format!("cannot inspect directory '{}': {e}", path.display()),
            ));
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| err("io_error", format!("cannot set 0700 permissions: {e}")))?;
    Ok(())
}

fn write_private_file(path: &Path, content: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            err(
                "io_error",
                format!("cannot create '{}': {e}", path.display()),
            )
        })?;
    file.write_all(content).map_err(|e| {
        err(
            "io_error",
            format!("cannot write '{}': {e}", path.display()),
        )
    })?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| {
            err(
                "io_error",
                format!("cannot set 0600 permissions on '{}': {e}", path.display()),
            )
        })?;
    Ok(())
}

fn sanitize_hostname(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
            out.push(c);
        } else if matches!(c, '.' | '_') {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if label(&trimmed) {
        trimmed
    } else if !trimmed.is_empty() && trimmed.as_bytes()[0].is_ascii_digit() {
        let prefixed = format!("w-{trimmed}");
        let capped: String = prefixed.chars().take(32).collect();
        let capped = capped.trim_end_matches('-').to_owned();
        if label(&capped) {
            capped
        } else {
            "worker-01".to_owned()
        }
    } else {
        "worker-01".to_owned()
    }
}

fn detect_hostname() -> String {
    if let Ok(contents) = fs::read_to_string("/etc/hostname") {
        let first = contents.lines().next().unwrap_or_default().trim();
        if !first.is_empty() {
            return sanitize_hostname(first);
        }
    }
    if let Ok(env_host) = env::var("HOSTNAME")
        && !env_host.trim().is_empty()
    {
        return sanitize_hostname(&env_host);
    }
    "worker-01".to_owned()
}

pub fn parse_init_args(args: &[OsString]) -> Result<InitConfig> {
    let usage = "cells-ctl init --output <dir> --domain <domain> --region <r> --pool <p> [--mode systemd|k8s] [--token-ttl <secs>]";
    let mut output: Option<PathBuf> = None;
    let mut domain: Option<String> = None;
    let mut region: Option<String> = None;
    let mut pool: Option<String> = None;
    let mut mode = BootstrapMode::Systemd;
    let mut token_ttl = DEFAULT_TOKEN_TTL_SECS;
    let mut seen = BTreeSet::new();

    let mut i = 0;
    while i < args.len() {
        let key = args[i]
            .to_str()
            .ok_or_else(|| err("invalid_argument", "non-UTF-8 argument"))?;
        if !key.starts_with("--") {
            return Err(
                json!({"error":"usage","detail":format!("unexpected argument '{key}'"),"usage":usage}),
            );
        }
        if !seen.insert(key.to_owned()) {
            return Err(err("duplicate_flag", format!("duplicate flag '{key}'")));
        }
        let val = args
            .get(i + 1)
            .and_then(|s| s.to_str())
            .ok_or_else(|| json!({"error":"missing_flag_value","flag":key,"usage":usage}))?;
        match key {
            "--output" => output = Some(PathBuf::from(val)),
            "--domain" => domain = Some(val.to_owned()),
            "--region" => region = Some(val.to_owned()),
            "--pool" => pool = Some(val.to_owned()),
            "--mode" => {
                mode = BootstrapMode::parse(val).map_err(|e| err("invalid_mode", e))?;
            }
            "--token-ttl" => {
                token_ttl = val.parse::<u64>().map_err(|_| {
                    err(
                        "invalid_token_ttl",
                        "token TTL must be an unsigned integer in seconds",
                    )
                })?;
            }
            _ => {
                return Err(json!({"error":"unknown_flag","flag":key,"usage":usage}));
            }
        }
        i += 2;
    }

    let output = output
        .ok_or_else(|| json!({"error":"missing_required_flag","flag":"--output","usage":usage}))?;
    let domain = domain
        .ok_or_else(|| json!({"error":"missing_required_flag","flag":"--domain","usage":usage}))?;
    let region = region
        .ok_or_else(|| json!({"error":"missing_required_flag","flag":"--region","usage":usage}))?;
    let pool =
        pool.ok_or_else(|| json!({"error":"missing_required_flag","flag":"--pool","usage":usage}))?;

    Ok(InitConfig {
        output,
        domain,
        region,
        pool,
        mode,
        token_ttl,
    })
}

pub fn execute_init(cfg: &InitConfig, now: u64) -> Result<Value> {
    let domain = validate_domain(&cfg.domain).map_err(|e| err("invalid_domain", e))?;
    if !label(&cfg.region) {
        return Err(err(
            "invalid_region",
            "region must be a lowercase label (1..=32 chars, starting with a letter)",
        ));
    }
    if !label(&cfg.pool) {
        return Err(err(
            "invalid_pool",
            "pool must be a lowercase label (1..=32 chars, starting with a letter)",
        ));
    }
    validate_output_path(&cfg.output, "bootstrap.json")?;

    let validated_cfg = InitConfig {
        output: cfg.output.clone(),
        domain,
        region: cfg.region.clone(),
        pool: cfg.pool.clone(),
        mode: cfg.mode,
        token_ttl: cfg.token_ttl,
    };

    let ca_seed: [u8; 32] = random_bytes().map_err(|e| err("entropy_error", e))?;
    let ca_fingerprint = format!("sha256:{}", hex_encode(&Sha256::digest(ca_seed)));
    let controller = templates::controller_url(&validated_cfg.domain);
    let portal = templates::portal_url(&validated_cfg.domain);

    let signed_token = JoinToken::mint(
        &controller,
        &validated_cfg.region,
        &validated_cfg.pool,
        now,
        validated_cfg.token_ttl,
        &ca_fingerprint,
    )
    .map_err(|e| err("invalid_token_config", e))?;

    let bootstrap_doc = templates::bootstrap_json(
        &validated_cfg,
        now,
        &ca_fingerprint,
        &signed_token.payload.token_id,
    );
    let token_doc = signed_token.to_file_json();
    let (subdir_name, artifacts) = templates::mode_artifacts(&validated_cfg, &ca_fingerprint);

    ensure_private_dir(&validated_cfg.output)?;
    let subdir = validated_cfg.output.join(subdir_name);
    ensure_private_dir(&subdir)?;

    let mut written_files = Vec::new();
    let bootstrap_bytes = serde_json::to_vec_pretty(&bootstrap_doc)
        .map_err(|e| err("serialization_error", e.to_string()))?;
    write_private_file(
        &validated_cfg.output.join("bootstrap.json"),
        &bootstrap_bytes,
    )?;
    written_files.push("bootstrap.json".to_owned());

    let token_bytes = serde_json::to_vec_pretty(&token_doc)
        .map_err(|e| err("serialization_error", e.to_string()))?;
    write_private_file(&validated_cfg.output.join("join-token.json"), &token_bytes)?;
    written_files.push("join-token.json".to_owned());

    for (filename, content) in artifacts {
        write_private_file(&subdir.join(filename), content.as_bytes())?;
        written_files.push(format!("{subdir_name}/{filename}"));
    }

    let join_command = format!(
        "cells-ctl join --server {controller} --token {} --region {} --pool {}",
        signed_token.encoded, validated_cfg.region, validated_cfg.pool
    );

    Ok(json!({
        "status": "initialized",
        "mode": validated_cfg.mode.as_str(),
        "output_dir": validated_cfg.output.display().to_string(),
        "domain": validated_cfg.domain,
        "region": validated_cfg.region,
        "pool": validated_cfg.pool,
        "controller_url": controller,
        "portal_url": portal,
        "token_id": signed_token.payload.token_id,
        "issued_at": signed_token.payload.issued_at,
        "expires_at": signed_token.payload.expires_at,
        "fingerprint": ca_fingerprint,
        "written_files": written_files,
        "join_command": join_command,
    }))
}

pub fn parse_join_args(args: &[OsString]) -> Result<JoinConfig> {
    let usage = "cells-ctl join --server <url> --token <token> --region <r> --pool <p> [--output <dir>] [--zone <z>] [--hostname <name>] [--wireguard-pubkey <b64>] [--wg-endpoint <host:port>] [--public-key-b64 <b64>] [--enroll] [--enroll-cert <path> --enroll-key <path>] [--enroll-cacert <path>] [--dry-run] [--allow-insecure-local]";
    let mut server: Option<String> = None;
    let mut token: Option<String> = None;
    let mut region: Option<String> = None;
    let mut pool: Option<String> = None;
    let mut zone = "a".to_owned();
    let mut hostname: Option<String> = None;
    let mut wireguard_pubkey: Option<String> = None;
    let mut wg_endpoint: Option<String> = None;
    let mut public_key_b64: Option<String> = None;
    let mut enroll_cert: Option<PathBuf> = None;
    let mut enroll_key: Option<PathBuf> = None;
    let mut enroll_cacert: Option<PathBuf> = None;
    let mut enroll = false;
    let mut output: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut allow_insecure_local = false;
    let mut seen = BTreeSet::new();

    let mut i = 0;
    while i < args.len() {
        let key = args[i]
            .to_str()
            .ok_or_else(|| err("invalid_argument", "non-UTF-8 argument"))?;
        if !key.starts_with("--") {
            return Err(
                json!({"error":"usage","detail":format!("unexpected argument '{key}'"),"usage":usage}),
            );
        }
        if !seen.insert(key.to_owned()) {
            return Err(err("duplicate_flag", format!("duplicate flag '{key}'")));
        }
        match key {
            "--enroll" => {
                enroll = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--allow-insecure-local" => {
                allow_insecure_local = true;
                i += 1;
            }
            "--server" | "--token" | "--region" | "--pool" | "--zone" | "--hostname"
            | "--wireguard-pubkey" | "--wg-endpoint" | "--public-key-b64" | "--enroll-cert"
            | "--enroll-key" | "--enroll-cacert" | "--output" => {
                let val = args.get(i + 1).and_then(|s| s.to_str()).ok_or_else(
                    || json!({"error":"missing_flag_value","flag":key,"usage":usage}),
                )?;
                match key {
                    "--server" => server = Some(val.to_owned()),
                    "--token" => token = Some(val.to_owned()),
                    "--region" => region = Some(val.to_owned()),
                    "--pool" => pool = Some(val.to_owned()),
                    "--zone" => zone = val.to_owned(),
                    "--hostname" => hostname = Some(val.to_owned()),
                    "--wireguard-pubkey" => wireguard_pubkey = Some(val.to_owned()),
                    "--wg-endpoint" => wg_endpoint = Some(val.to_owned()),
                    "--public-key-b64" => public_key_b64 = Some(val.to_owned()),
                    "--enroll-cert" => enroll_cert = Some(PathBuf::from(val)),
                    "--enroll-key" => enroll_key = Some(PathBuf::from(val)),
                    "--enroll-cacert" => enroll_cacert = Some(PathBuf::from(val)),
                    "--output" => output = Some(PathBuf::from(val)),
                    _ => unreachable!(),
                }
                i += 2;
            }
            _ => {
                return Err(json!({"error":"unknown_flag","flag":key,"usage":usage}));
            }
        }
    }

    let server = server
        .ok_or_else(|| json!({"error":"missing_required_flag","flag":"--server","usage":usage}))?;
    let token = token
        .ok_or_else(|| json!({"error":"missing_required_flag","flag":"--token","usage":usage}))?;
    let region = region
        .ok_or_else(|| json!({"error":"missing_required_flag","flag":"--region","usage":usage}))?;
    let pool =
        pool.ok_or_else(|| json!({"error":"missing_required_flag","flag":"--pool","usage":usage}))?;

    if enroll_cert.is_some() != enroll_key.is_some() {
        return Err(err(
            "invalid_enroll_tls",
            "--enroll-cert and --enroll-key must be specified together",
        ));
    }

    Ok(JoinConfig {
        server,
        token,
        region,
        pool,
        zone,
        hostname,
        wireguard_pubkey,
        wg_endpoint,
        public_key_b64,
        enroll_cert,
        enroll_key,
        enroll_cacert,
        enroll,
        output,
        dry_run,
        allow_insecure_local,
    })
}

fn default_worker_output() -> Result<PathBuf> {
    let home = env::var_os("HOME").ok_or_else(|| {
        err(
            "missing_output_dir",
            "provide --output <dir> or set HOME for default worker config path",
        )
    })?;
    Ok(PathBuf::from(home).join(".config/bitop-cells/worker"))
}

pub fn execute_join(cfg: &JoinConfig, probe: &dyn PreflightProbe, now: u64) -> Result<Value> {
    execute_join_with_transport(cfg, probe, &CurlEnrollTransport, now)
}

pub fn execute_join_with_transport(
    cfg: &JoinConfig,
    probe: &dyn PreflightProbe,
    transport: &dyn EnrollTransport,
    now: u64,
) -> Result<Value> {
    let server_url = validate_server_url(&cfg.server, cfg.allow_insecure_local)
        .map_err(|e| err("invalid_server_url", e))?;
    if !label(&cfg.region) {
        return Err(err(
            "invalid_region",
            "region must be a lowercase label (1..=32 chars, starting with a letter)",
        ));
    }
    if !label(&cfg.pool) {
        return Err(err(
            "invalid_pool",
            "pool must be a lowercase label (1..=32 chars, starting with a letter)",
        ));
    }
    if !label(&cfg.zone) {
        return Err(err(
            "invalid_zone",
            "zone must be a lowercase label (1..=32 chars, starting with a letter)",
        ));
    }

    let host = match &cfg.hostname {
        Some(h) => {
            if !label(h) {
                return Err(err(
                    "invalid_hostname",
                    "hostname must be a lowercase label (1..=32 chars, starting with a letter)",
                ));
            }
            h.clone()
        }
        None => detect_hostname(),
    };

    let wireguard_pubkey = match &cfg.wireguard_pubkey {
        Some(pk) => {
            Some(validate_wireguard_pubkey(pk).map_err(|e| err("invalid_wireguard_pubkey", e))?)
        }
        None => None,
    };
    let wg_endpoint = match &cfg.wg_endpoint {
        Some(ep) => Some(validate_wg_endpoint(ep).map_err(|e| err("invalid_wg_endpoint", e))?),
        None => None,
    };
    let public_key_b64 = match &cfg.public_key_b64 {
        Some(pk) => validate_public_key_b64(pk).map_err(|e| err("invalid_public_key_b64", e))?,
        None => String::new(),
    };
    if let Some(p) = &cfg.enroll_cert {
        validate_cert_file_arg(p, "--enroll-cert")?;
    }
    if let Some(p) = &cfg.enroll_key {
        validate_cert_file_arg(p, "--enroll-key")?;
    }
    if let Some(p) = &cfg.enroll_cacert {
        validate_cert_file_arg(p, "--enroll-cacert")?;
    }
    if cfg.enroll_cert.is_some() != cfg.enroll_key.is_some() {
        return Err(err(
            "invalid_enroll_tls",
            "--enroll-cert and --enroll-key must be specified together",
        ));
    }

    let (token_id, ca_fingerprint) = if is_dynamic_join_token(&cfg.token) {
        let digest = hex_encode(&Sha256::digest(cfg.token.as_bytes()));
        (format!("jt_{}", &digest[..32]), format!("sha256:{digest}"))
    } else {
        let parsed = ParsedJoinToken::parse_encoded(&cfg.token, cfg.allow_insecure_local)
            .map_err(|e| err("invalid_join_token", e))?;
        parsed
            .verify_expiry(now)
            .map_err(|e| err("expired_join_token", e))?;

        if parsed.payload.server_url != server_url {
            return Err(err(
                "token_server_mismatch",
                "join token server_url does not match --server",
            ));
        }
        if parsed.payload.region != cfg.region {
            return Err(err(
                "token_region_mismatch",
                "join token region does not match --region",
            ));
        }
        if parsed.payload.pool != cfg.pool {
            return Err(err(
                "token_pool_mismatch",
                "join token pool does not match --pool",
            ));
        }
        (parsed.payload.token_id, parsed.payload.fingerprint)
    };

    let resolved_output = match (&cfg.output, cfg.dry_run) {
        (Some(dir), _) => {
            validate_output_path(dir, "worker.json")?;
            Some(dir.clone())
        }
        (None, true) => None,
        (None, false) => {
            let dir = default_worker_output()?;
            validate_output_path(&dir, "worker.json")?;
            Some(dir)
        }
    };

    let disk_probe_path = resolved_output.as_deref().unwrap_or_else(|| Path::new("/"));
    let report = PreflightReport::evaluate(probe.observe(disk_probe_path));
    if !report.ready {
        return Err(json!({
            "error": "preflight_failed",
            "failures": report.failures,
            "preflight": report.to_json(),
        }));
    }

    let enrollment = HostJoinRequest {
        host: host.clone(),
        region: cfg.region.clone(),
        zone: cfg.zone.clone(),
        pool: cfg.pool.clone(),
        arch: report.arch.clone(),
        capabilities: report.capabilities.clone(),
        preflight: report.clone(),
        wireguard_pubkey: wireguard_pubkey.clone(),
        token_id,
    };

    let approval_endpoint = format!("POST /v1/admin/hosts/{host}/approve");
    let enroll_endpoint = format!("{server_url}/v1/admin/hosts/enroll");
    let enroll_payload = json!({
        "token": cfg.token,
        "host": host,
        "region": cfg.region,
        "zone": cfg.zone,
        "pool": cfg.pool,
        "arch": report.arch,
        "runtimes": report.capabilities,
        "public_key_b64": public_key_b64,
        "wg_public_key": wireguard_pubkey,
        "wg_endpoint": wg_endpoint,
        "capabilities": report.to_json(),
    });

    if cfg.dry_run {
        let mut response = json!({
            "status": "dry_run",
            "server_url": server_url,
            "approval_endpoint": approval_endpoint,
            "enrollment_request": enrollment.to_json(),
            "preflight": report.to_json(),
            "written_files": [],
        });
        if cfg.enroll {
            response["enroll"] = json!(true);
            response["enroll_endpoint"] = json!(enroll_endpoint);
        }
        return Ok(response);
    }

    let out_dir = resolved_output.expect("non-dry-run join always resolves output directory");
    ensure_private_dir(&out_dir)?;
    let systemd_dir = out_dir.join("systemd");
    ensure_private_dir(&systemd_dir)?;

    let worker_doc = templates::worker_json(&server_url, &ca_fingerprint, &enrollment);
    let worker_bytes = serde_json::to_vec_pretty(&worker_doc)
        .map_err(|e| err("serialization_error", e.to_string()))?;
    write_private_file(&out_dir.join("worker.json"), &worker_bytes)?;

    let unit_content = templates::worker_systemd_unit(&server_url, &enrollment);
    write_private_file(
        &systemd_dir.join("cells-worker.service"),
        unit_content.as_bytes(),
    )?;

    let written_files = vec!["worker.json", "systemd/cells-worker.service"];

    if cfg.enroll {
        let enroll_response = transport.post_enroll(cfg, &server_url, &enroll_payload)?;
        return Ok(json!({
            "status": "enrolled_pending_approval",
            "output_dir": out_dir.display().to_string(),
            "server_url": server_url,
            "enroll_endpoint": enroll_endpoint,
            "enroll_response": enroll_response,
            "approval_endpoint": approval_endpoint,
            "enrollment_request": enrollment.to_json(),
            "preflight": report.to_json(),
            "written_files": written_files,
        }));
    }

    Ok(json!({
        "status": "pending_approval",
        "output_dir": out_dir.display().to_string(),
        "server_url": server_url,
        "approval_endpoint": approval_endpoint,
        "enrollment_request": enrollment.to_json(),
        "preflight": report.to_json(),
        "written_files": written_files,
    }))
}

pub fn run_init(args: &[OsString]) -> Result<Value> {
    let cfg = parse_init_args(args)?;
    let now = epoch()?;
    execute_init(&cfg, now)
}

pub fn run_join(args: &[OsString]) -> Result<Value> {
    let cfg = parse_join_args(args)?;
    let now = epoch()?;
    execute_join(&cfg, &SystemProbe, now)
}
