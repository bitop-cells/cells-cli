//! Pure, injectable host preflight checks for worker node join.
//!
//! All system inspection is behind `PreflightProbe` so unit tests can evaluate
//! KVM-only, containerd-only, dual-runtime, and missing-runtime scenarios
//! deterministically without touching host devices or external binaries.

use serde_json::{Value, json};
use std::{
    env,
    fs::{self, OpenOptions},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub const MIN_AVAILABLE_DISK_GIB: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostObservation {
    pub os: String,
    pub arch: String,
    pub kvm_available: bool,
    pub firecracker_available: bool,
    pub containerd_available: bool,
    pub runc_available: bool,
    pub cgroup_v2: bool,
    pub available_disk_gib: u64,
}

pub trait PreflightProbe {
    fn observe(&self, disk_path: &Path) -> HostObservation;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProbe;

impl PreflightProbe for SystemProbe {
    fn observe(&self, disk_path: &Path) -> HostObservation {
        let os = env::consts::OS.to_owned();
        let arch = normalize_arch(env::consts::ARCH).to_owned();
        let kvm_available = check_kvm();
        let firecracker_available = command_available("firecracker");
        let containerd_available = command_available("containerd")
            || Path::new("/run/containerd/containerd.sock").exists();
        let runc_available = command_available("runc");
        let cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").is_file();
        let available_disk_gib = available_disk_gib(disk_path).unwrap_or(0);

        HostObservation {
            os,
            arch,
            kvm_available,
            firecracker_available,
            containerd_available,
            runc_available,
            cgroup_v2,
            available_disk_gib,
        }
    }
}

pub fn normalize_arch(raw: &str) -> &str {
    match raw {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        other => other,
    }
}

fn check_kvm() -> bool {
    let path = Path::new("/dev/kvm");
    if !path.exists() {
        return false;
    }
    OpenOptions::new().read(true).write(true).open(path).is_ok()
}

fn command_available(binary: &str) -> bool {
    let mut dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|raw| env::split_paths(&raw).collect())
        .unwrap_or_default();
    for standard in ["/usr/local/bin", "/usr/bin", "/usr/sbin", "/sbin", "/bin"] {
        let candidate = PathBuf::from(standard);
        if !dirs.contains(&candidate) {
            dirs.push(candidate);
        }
    }
    dirs.into_iter().any(|dir| {
        let full = dir.join(binary);
        fs::metadata(&full)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    })
}

/// Parse POSIX `df -Pk` output without unsafe syscalls.
pub fn parse_df_available_gib(stdout: &str) -> Option<u64> {
    let line = stdout.lines().skip(1).find(|l| !l.trim().is_empty())?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let avail_kib: u64 = cols[3].parse().ok()?;
    Some(avail_kib / (1024 * 1024))
}

fn available_disk_gib(path: &Path) -> Option<u64> {
    let mut target = path;
    while !target.exists() {
        target = target.parent()?;
    }
    let output = Command::new("df")
        .arg("-Pk")
        .arg("--")
        .arg(target)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    parse_df_available_gib(&stdout)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightReport {
    pub os: String,
    pub arch: String,
    pub kvm_available: bool,
    pub firecracker_available: bool,
    pub containerd_available: bool,
    pub runc_available: bool,
    pub cgroup_v2: bool,
    pub available_disk_gib: u64,
    pub min_disk_gib: u64,
    pub capabilities: Vec<String>,
    pub checks: Vec<PreflightCheck>,
    pub failures: Vec<String>,
    pub ready: bool,
}

impl PreflightReport {
    pub fn evaluate(obs: HostObservation) -> Self {
        let arch = normalize_arch(&obs.arch).to_owned();
        let os_ok = obs.os == "linux";
        let arch_ok = matches!(arch.as_str(), "amd64" | "arm64");
        let disk_ok = obs.available_disk_gib >= MIN_AVAILABLE_DISK_GIB;

        let microvm_ready = os_ok && obs.kvm_available && obs.firecracker_available;
        let container_ready =
            os_ok && obs.containerd_available && obs.runc_available && obs.cgroup_v2;

        let mut capabilities = Vec::new();
        if microvm_ready {
            capabilities.push("microvm".to_owned());
        }
        if container_ready {
            capabilities.push("container".to_owned());
        }

        let mut failures = Vec::new();
        if !os_ok {
            failures.push(format!(
                "unsupported operating system '{}' (linux required)",
                obs.os
            ));
        }
        if !arch_ok {
            failures.push(format!(
                "unsupported CPU architecture '{arch}' (amd64 or arm64 required)"
            ));
        }
        if capabilities.is_empty() {
            failures.push(
                "no supported workload runtime detected (need /dev/kvm + firecracker for microvm, or containerd + runc + cgroup v2 for container)".into(),
            );
        }
        if !disk_ok {
            failures.push(format!(
                "insufficient available disk space: {} GiB available, need at least {} GiB",
                obs.available_disk_gib, MIN_AVAILABLE_DISK_GIB
            ));
        }

        let checks = vec![
            PreflightCheck {
                name: "os",
                ok: os_ok,
                detail: obs.os.clone(),
            },
            PreflightCheck {
                name: "arch",
                ok: arch_ok,
                detail: arch.clone(),
            },
            PreflightCheck {
                name: "kvm",
                ok: obs.kvm_available,
                detail: if obs.kvm_available {
                    "/dev/kvm accessible".into()
                } else {
                    "/dev/kvm unavailable".into()
                },
            },
            PreflightCheck {
                name: "firecracker",
                ok: obs.firecracker_available,
                detail: if obs.firecracker_available {
                    "firecracker binary present".into()
                } else {
                    "firecracker binary not found".into()
                },
            },
            PreflightCheck {
                name: "containerd",
                ok: obs.containerd_available,
                detail: if obs.containerd_available {
                    "containerd available".into()
                } else {
                    "containerd not found".into()
                },
            },
            PreflightCheck {
                name: "runc",
                ok: obs.runc_available,
                detail: if obs.runc_available {
                    "runc binary present".into()
                } else {
                    "runc binary not found".into()
                },
            },
            PreflightCheck {
                name: "cgroup_v2",
                ok: obs.cgroup_v2,
                detail: if obs.cgroup_v2 {
                    "unified cgroup v2 hierarchy active".into()
                } else {
                    "cgroup v2 not detected".into()
                },
            },
            PreflightCheck {
                name: "disk_space",
                ok: disk_ok,
                detail: format!(
                    "{} GiB available (minimum {} GiB)",
                    obs.available_disk_gib, MIN_AVAILABLE_DISK_GIB
                ),
            },
        ];

        let ready = failures.is_empty();
        Self {
            os: obs.os,
            arch,
            kvm_available: obs.kvm_available,
            firecracker_available: obs.firecracker_available,
            containerd_available: obs.containerd_available,
            runc_available: obs.runc_available,
            cgroup_v2: obs.cgroup_v2,
            available_disk_gib: obs.available_disk_gib,
            min_disk_gib: MIN_AVAILABLE_DISK_GIB,
            capabilities,
            checks,
            failures,
            ready,
        }
    }

    pub fn to_json(&self) -> Value {
        let checks: Vec<Value> = self
            .checks
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "ok": c.ok,
                    "detail": c.detail,
                })
            })
            .collect();
        json!({
            "os": self.os,
            "arch": self.arch,
            "kvm_available": self.kvm_available,
            "firecracker_available": self.firecracker_available,
            "containerd_available": self.containerd_available,
            "runc_available": self.runc_available,
            "cgroup_v2": self.cgroup_v2,
            "available_disk_gib": self.available_disk_gib,
            "min_disk_gib": self.min_disk_gib,
            "capabilities": self.capabilities,
            "checks": checks,
            "failures": self.failures,
            "ready": self.ready,
        })
    }
}
