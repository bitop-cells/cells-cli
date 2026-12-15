#!/usr/bin/env bash
# Bitop Cells hardened 1-command worker installer (RC89).
#
# Idempotently validates Linux/arch & runtime preflight, downloads and verifies
# SHA-256 checksums for cells-ctl & cells-agent binaries, generates local 0600
# host and WireGuard keys, runs `cells-ctl join --enroll`, and installs/enables
# the cells-worker systemd service.
set -euo pipefail
umask 077

SERVER=""
TOKEN=""
REGION=""
ZONE="a"
POOL=""
HOSTNAME_ARG=""
RELEASE_BASE="${CELLS_RELEASE_BASE:-https://github.com/bitop-cells/cells-cli/releases/latest/download}"
CONFIG_DIR="${CELLS_CONFIG_DIR:-/etc/bitop-cells}"
BIN_DIR="${CELLS_BIN_DIR:-/usr/local/bin}"
LIBEXEC_DIR="${CELLS_LIBEXEC_DIR:-/usr/local/libexec}"
ENROLL_CERT=""
ENROLL_KEY=""
ENROLL_CACERT=""
WG_ENDPOINT=""
SKIP_DOWNLOAD=0
DRY_RUN=0
ALLOW_INSECURE_LOCAL=0
MIN_DISK_GIB=10

TMP_DIR=""
cleanup() {
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup EXIT INT TERM

usage() {
    cat <<'EOF'
Usage: install-worker.sh --server <https://...> --token <cells_jt_v1....> --region <r> --pool <p> [options]

Required:
  --server <url>            Controller HTTPS URL (e.g. https://cells.example.com:8443)
  --token <token>           Short-lived join token (cells_jt_v1.<hex> or signed token)
  --region <label>          Target region label
  --pool <label>            Target compute pool label

Optional:
  --zone <label>            Target zone label (default: a)
  --hostname <label>        Explicit worker host label
  --wg-endpoint <host:port> Advertised WireGuard endpoint for direct mesh routing
  --release-base <url>      HTTPS base URL containing binaries and SHA256SUMS
  --config-dir <dir>        Worker config directory (default: /etc/bitop-cells)
  --bin-dir <dir>           CLI install directory (default: /usr/local/bin)
  --libexec-dir <dir>       Agent install directory (default: /usr/local/libexec)
  --enroll-cert <path>      Optional client certificate for controller mTLS enrollment
  --enroll-key <path>       Optional client private key for controller mTLS enrollment
  --enroll-cacert <path>    Optional CA bundle for controller TLS verification
  --skip-download           Use pre-installed cells-ctl / cells-agent binaries
  --dry-run                 Validate preflight and print staged enrollment without modifying host
  --allow-insecure-local    Allow http:// loopback controller URLs for local testing
  -h, --help                Show this help
EOF
}

die() {
    printf 'cells-installer: error: %s\n' "$*" >&2
    exit 1
}

log() {
    printf 'cells-installer: %s\n' "$*"
}

valid_label() {
    [[ "$1" =~ ^[a-z0-9][a-z0-9_-]{0,63}$ ]]
}

valid_https_url() {
    local url="$1"
    if [[ "${url}" =~ [[:space:]] || "${url}" == *".."* ]]; then
        return 1
    fi
    if [[ "${url}" == https://* ]]; then
        return 0
    fi
    if [[ "${ALLOW_INSECURE_LOCAL}" -eq 1 && "${url}" =~ ^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?(/.*)?$ ]]; then
        return 0
    fi
    return 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server)
            [[ $# -ge 2 ]] || die "missing value for --server"
            SERVER="$2"; shift 2 ;;
        --token)
            [[ $# -ge 2 ]] || die "missing value for --token"
            TOKEN="$2"; shift 2 ;;
        --region)
            [[ $# -ge 2 ]] || die "missing value for --region"
            REGION="$2"; shift 2 ;;
        --zone)
            [[ $# -ge 2 ]] || die "missing value for --zone"
            ZONE="$2"; shift 2 ;;
        --pool)
            [[ $# -ge 2 ]] || die "missing value for --pool"
            POOL="$2"; shift 2 ;;
        --hostname)
            [[ $# -ge 2 ]] || die "missing value for --hostname"
            HOSTNAME_ARG="$2"; shift 2 ;;
        --wg-endpoint)
            [[ $# -ge 2 ]] || die "missing value for --wg-endpoint"
            WG_ENDPOINT="$2"; shift 2 ;;
        --release-base)
            [[ $# -ge 2 ]] || die "missing value for --release-base"
            RELEASE_BASE="$2"; shift 2 ;;
        --config-dir)
            [[ $# -ge 2 ]] || die "missing value for --config-dir"
            CONFIG_DIR="$2"; shift 2 ;;
        --bin-dir)
            [[ $# -ge 2 ]] || die "missing value for --bin-dir"
            BIN_DIR="$2"; shift 2 ;;
        --libexec-dir)
            [[ $# -ge 2 ]] || die "missing value for --libexec-dir"
            LIBEXEC_DIR="$2"; shift 2 ;;
        --enroll-cert)
            [[ $# -ge 2 ]] || die "missing value for --enroll-cert"
            ENROLL_CERT="$2"; shift 2 ;;
        --enroll-key)
            [[ $# -ge 2 ]] || die "missing value for --enroll-key"
            ENROLL_KEY="$2"; shift 2 ;;
        --enroll-cacert)
            [[ $# -ge 2 ]] || die "missing value for --enroll-cacert"
            ENROLL_CACERT="$2"; shift 2 ;;
        --skip-download)
            SKIP_DOWNLOAD=1; shift ;;
        --dry-run)
            DRY_RUN=1; shift ;;
        --allow-insecure-local)
            ALLOW_INSECURE_LOCAL=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            die "unknown argument: $1" ;;
    esac
done

[[ -n "${SERVER}" ]] || die "--server is required"
[[ -n "${TOKEN}" ]] || die "--token is required"
[[ -n "${REGION}" ]] || die "--region is required"
[[ -n "${POOL}" ]] || die "--pool is required"

valid_https_url "${SERVER}" || die "invalid --server URL (must be https://)"
valid_label "${REGION}" || die "invalid --region label"
valid_label "${ZONE}" || die "invalid --zone label"
valid_label "${POOL}" || die "invalid --pool label"
if [[ -n "${HOSTNAME_ARG}" ]]; then
    valid_label "${HOSTNAME_ARG}" || die "invalid --hostname label"
fi
[[ "${TOKEN}" == cells_jt_v1.* && ! "${TOKEN}" =~ [[:space:]] ]] || die "invalid join token format"

# 1. Detect OS and CPU architecture.
OS_NAME="$(uname -s)"
[[ "${OS_NAME}" == "Linux" ]] || die "unsupported OS '${OS_NAME}'; Linux is required"

RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "unsupported CPU architecture '${RAW_ARCH}'; amd64 or arm64 required" ;;
esac
log "detected platform linux/${ARCH}"

# 2. Host preflight checks: /dev/kvm, firecracker, containerd, runc, cgroup v2, disk space.
KVM_OK=0
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_OK=1
fi
FC_OK=0
if command -v firecracker >/dev/null 2>&1; then
    FC_OK=1
fi
CONTAINERD_OK=0
if command -v containerd >/dev/null 2>&1 || [[ -S /run/containerd/containerd.sock ]]; then
    CONTAINERD_OK=1
fi
RUNC_OK=0
if command -v runc >/dev/null 2>&1; then
    RUNC_OK=1
fi
CGROUP_V2_OK=0
if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    CGROUP_V2_OK=1
fi

MICROVM_READY=0
if [[ "${KVM_OK}" -eq 1 && "${FC_OK}" -eq 1 ]]; then
    MICROVM_READY=1
fi
CONTAINER_READY=0
if [[ "${CONTAINERD_OK}" -eq 1 && "${RUNC_OK}" -eq 1 && "${CGROUP_V2_OK}" -eq 1 ]]; then
    CONTAINER_READY=1
fi

DISK_PROBE_DIR="${CONFIG_DIR}"
while [[ ! -e "${DISK_PROBE_DIR}" && "${DISK_PROBE_DIR}" != "/" ]]; do
    DISK_PROBE_DIR="$(dirname "${DISK_PROBE_DIR}")"
done
AVAIL_KIB="$(df -Pk -- "${DISK_PROBE_DIR}" | awk 'NR==2 {print $4}')"
if [[ -z "${AVAIL_KIB}" || ! "${AVAIL_KIB}" =~ ^[0-9]+$ ]]; then
    die "unable to determine available disk space for ${DISK_PROBE_DIR}"
fi
AVAIL_GIB="$(( AVAIL_KIB / 1048576 ))"

log "preflight: kvm=${KVM_OK} firecracker=${FC_OK} containerd=${CONTAINERD_OK} runc=${RUNC_OK} cgroup_v2=${CGROUP_V2_OK} disk=${AVAIL_GIB}GiB"

if [[ "${MICROVM_READY}" -eq 0 && "${CONTAINER_READY}" -eq 0 ]]; then
    die "no supported runtime ready (need /dev/kvm + firecracker for microvm, or containerd + runc + cgroup v2 for container)"
fi
if [[ "${AVAIL_GIB}" -lt "${MIN_DISK_GIB}" ]]; then
    die "insufficient disk space: ${AVAIL_GIB} GiB available, need at least ${MIN_DISK_GIB} GiB"
fi

# 3. Verify SHA-256 helper.
sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "sha256sum or shasum is required to verify binary integrity"
    fi
}

fetch_file() {
    local url="$1"
    local dest="$2"
    command -v curl >/dev/null 2>&1 || die "curl is required to download release artifacts"
    if [[ "${ALLOW_INSECURE_LOCAL}" -eq 1 && "${url}" == http://* ]]; then
        curl -fsSL --max-time 60 --output "${dest}" "${url}"
    else
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 --output "${dest}" "${url}"
    fi
}

verify_and_install_bin() {
    local artifact_name="$1"
    local dest_path="$2"
    local sums_file="$3"

    local expected_hash
    expected_hash="$(awk -v name="${artifact_name}" '$2 == name || $2 == ("*" name) {print $1; exit}' "${sums_file}")"
    [[ "${expected_hash}" =~ ^[a-f0-9]{64}$ ]] || die "missing valid SHA-256 entry for ${artifact_name} in SHA256SUMS"

    if [[ -x "${dest_path}" ]]; then
        local current_hash
        current_hash="$(sha256_file "${dest_path}")"
        if [[ "${current_hash}" == "${expected_hash}" ]]; then
            log "${dest_path} already matches verified SHA-256 (${expected_hash:0:12}…)"
            return 0
        fi
    fi

    local staged="${TMP_DIR}/${artifact_name}"
    fetch_file "${RELEASE_BASE%/}/${artifact_name}" "${staged}"
    local actual_hash
    actual_hash="$(sha256_file "${staged}")"
    if [[ "${actual_hash}" != "${expected_hash}" ]]; then
        die "SHA-256 checksum mismatch for ${artifact_name}: expected ${expected_hash}, got ${actual_hash}"
    fi

    install -d -m 0755 "$(dirname "${dest_path}")"
    install -m 0755 "${staged}" "${dest_path}"
    log "installed verified binary ${dest_path} (${actual_hash:0:12}…)"
}

if [[ "${SKIP_DOWNLOAD}" -eq 0 && "${DRY_RUN}" -eq 0 ]]; then
    valid_https_url "${RELEASE_BASE}" || die "invalid --release-base URL (must be https://)"
    TMP_DIR="$(mktemp -d)"
    chmod 0700 "${TMP_DIR}"
    SUMS_PATH="${TMP_DIR}/SHA256SUMS"
    log "downloading SHA256SUMS from ${RELEASE_BASE%/}/SHA256SUMS"
    fetch_file "${RELEASE_BASE%/}/SHA256SUMS" "${SUMS_PATH}"
    verify_and_install_bin "cells-ctl-linux-${ARCH}" "${BIN_DIR}/cells-ctl" "${SUMS_PATH}"
    verify_and_install_bin "cells-agent-linux-${ARCH}" "${LIBEXEC_DIR}/cells-agent" "${SUMS_PATH}"
fi

CELLS_CTL="${BIN_DIR}/cells-ctl"
if [[ ! -x "${CELLS_CTL}" ]]; then
    CELLS_CTL="$(command -v cells-ctl || true)"
fi
[[ -n "${CELLS_CTL}" && -x "${CELLS_CTL}" ]] || die "cells-ctl binary not found (checked ${BIN_DIR}/cells-ctl and PATH)"

# 4. Stage 0700 config directory and idempotently generate local WireGuard & host identity keys (0600).
WG_PUBKEY=""
HOST_PUBKEY_B64=""
WORKER_OUT="${CONFIG_DIR}/worker"

if [[ "${DRY_RUN}" -eq 0 ]]; then
    install -d -m 0700 "${CONFIG_DIR}"
    WG_KEY_PATH="${CONFIG_DIR}/wg-private.key"
    if command -v wg >/dev/null 2>&1; then
        if [[ ! -f "${WG_KEY_PATH}" ]]; then
            wg genkey > "${WG_KEY_PATH}"
            chmod 0600 "${WG_KEY_PATH}"
            log "generated WireGuard private key at ${WG_KEY_PATH} (0600)"
        fi
        WG_PUBKEY="$(wg pubkey < "${WG_KEY_PATH}")"
    else
        log "wireguard-tools (wg) not installed; continuing without WireGuard peer key"
    fi

    HOST_KEY_PATH="${CONFIG_DIR}/host-ed25519.key"
    HOST_PUB_PATH="${CONFIG_DIR}/host-ed25519.pub.b64"
    if command -v openssl >/dev/null 2>&1; then
        if [[ ! -f "${HOST_KEY_PATH}" ]]; then
            openssl genpkey -algorithm ED25519 -out "${HOST_KEY_PATH}" >/dev/null 2>&1
            chmod 0600 "${HOST_KEY_PATH}"
            log "generated host identity private key at ${HOST_KEY_PATH} (0600)"
        fi
        if [[ ! -f "${HOST_PUB_PATH}" ]]; then
            openssl pkey -in "${HOST_KEY_PATH}" -pubout -outform DER 2>/dev/null | base64 | tr -d '\n' > "${HOST_PUB_PATH}"
            chmod 0600 "${HOST_PUB_PATH}"
        fi
        HOST_PUBKEY_B64="$(cat "${HOST_PUB_PATH}")"
    fi
fi

# 5. Invoke `cells-ctl join --enroll` to stage worker config and submit enrollment request.
JOIN_ARGS=(
    join
    --server "${SERVER}"
    --token "${TOKEN}"
    --region "${REGION}"
    --zone "${ZONE}"
    --pool "${POOL}"
    --enroll
)
if [[ -n "${HOSTNAME_ARG}" ]]; then
    JOIN_ARGS+=(--hostname "${HOSTNAME_ARG}")
fi
if [[ -n "${WG_PUBKEY}" ]]; then
    JOIN_ARGS+=(--wireguard-pubkey "${WG_PUBKEY}")
fi
if [[ -n "${WG_ENDPOINT}" ]]; then
    JOIN_ARGS+=(--wg-endpoint "${WG_ENDPOINT}")
fi
if [[ -n "${HOST_PUBKEY_B64}" ]]; then
    JOIN_ARGS+=(--public-key-b64 "${HOST_PUBKEY_B64}")
fi
if [[ -n "${ENROLL_CERT}" ]]; then
    JOIN_ARGS+=(--enroll-cert "${ENROLL_CERT}")
fi
if [[ -n "${ENROLL_KEY}" ]]; then
    JOIN_ARGS+=(--enroll-key "${ENROLL_KEY}")
fi
if [[ -n "${ENROLL_CACERT}" ]]; then
    JOIN_ARGS+=(--enroll-cacert "${ENROLL_CACERT}")
fi
if [[ "${ALLOW_INSECURE_LOCAL}" -eq 1 ]]; then
    JOIN_ARGS+=(--allow-insecure-local)
fi
if [[ "${DRY_RUN}" -eq 1 ]]; then
    JOIN_ARGS+=(--dry-run)
else
    JOIN_ARGS+=(--output "${WORKER_OUT}")
fi

if [[ "${DRY_RUN}" -eq 0 && -f "${WORKER_OUT}/worker.json" ]]; then
    log "existing staged worker config found at ${WORKER_OUT}/worker.json; preserving config (idempotent)"
else
    log "running cells-ctl join --enroll"
    "${CELLS_CTL}" "${JOIN_ARGS[@]}"
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "dry-run completed; no files or systemd units modified"
    exit 0
fi

# 6. Create service account (if absent) and install/enable systemd unit cleanly.
if [[ "$(id -u)" -eq 0 ]]; then
    if ! id -u cells-worker >/dev/null 2>&1; then
        if command -v useradd >/dev/null 2>&1; then
            useradd --system --home-dir /var/lib/bitop-cells-worker --shell /usr/sbin/nologin cells-worker
            log "created system user cells-worker"
        fi
    fi

    UNIT_SRC="${WORKER_OUT}/systemd/cells-worker.service"
    UNIT_DST="/etc/systemd/system/cells-worker.service"
    if [[ -f "${UNIT_SRC}" && -d /etc/systemd/system ]]; then
        install -m 0644 "${UNIT_SRC}" "${UNIT_DST}"
        if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
            systemctl daemon-reload
            systemctl enable cells-worker.service
            log "installed and enabled cells-worker.service"
        else
            log "installed ${UNIT_DST} (systemd not active in current environment)"
        fi
    fi
else
    log "not running as root; skipped system user and /etc/systemd/system installation"
fi

log "worker staged and enrollment submitted. Approve this host in the Bitop Cells Admin Console to complete onboarding."
