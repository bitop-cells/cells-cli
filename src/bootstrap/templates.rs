//! Rendered configuration, SQL, systemd unit, and Kubernetes manifest templates
//! for self-hosted control-plane bootstrap (`init`) and worker enrollment (`join`).

use super::{BootstrapMode, HostJoinRequest, InitConfig};
use serde_json::{Value, json};

pub fn controller_url(domain: &str) -> String {
    format!("https://{domain}:8443")
}

pub fn portal_url(domain: &str) -> String {
    format!("https://portal.{domain}")
}

pub fn postgres_init_sql(domain: &str, region: &str, pool: &str) -> String {
    format!(
        r#"-- Bitop Cells control-plane bootstrap SQL for {domain}
-- Apply as a PostgreSQL superuser against a TLS-enforced database cluster.
-- Authentication uses mTLS client certificates (no static database password).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cells_control') THEN
        CREATE ROLE cells_control LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS cells_pools (
    pool_name text PRIMARY KEY,
    region text NOT NULL,
    trust text NOT NULL DEFAULT 'private',
    default_arch text NOT NULL DEFAULT 'amd64',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS cells_members (
    account text PRIMARY KEY,
    role text NOT NULL CHECK (role IN ('viewer', 'member', 'submitter', 'runner', 'manager', 'operator')),
    kind text NOT NULL DEFAULT 'human',
    quota integer NOT NULL DEFAULT 4 CHECK (quota >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS cells_join_tokens (
    token_id text PRIMARY KEY,
    region text NOT NULL,
    pool text NOT NULL REFERENCES cells_pools(pool_name),
    fingerprint text NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    single_use boolean NOT NULL DEFAULT true,
    consumed_at timestamptz,
    consumed_by text
);

CREATE TABLE IF NOT EXISTS cells_host_enrollments (
    host text PRIMARY KEY,
    region text NOT NULL,
    zone text NOT NULL,
    pool text NOT NULL REFERENCES cells_pools(pool_name),
    arch text NOT NULL CHECK (arch IN ('amd64', 'arm64')),
    capabilities jsonb NOT NULL,
    preflight jsonb NOT NULL,
    wireguard_pubkey text,
    token_id text NOT NULL REFERENCES cells_join_tokens(token_id),
    status text NOT NULL DEFAULT 'pending_approval'
        CHECK (status IN ('pending_approval', 'approved', 'rejected', 'revoked')),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    approved_at timestamptz,
    approved_by text
);

INSERT INTO cells_pools (pool_name, region, trust, default_arch)
VALUES ('{pool}', '{region}', 'private', 'amd64')
ON CONFLICT (pool_name) DO NOTHING;

INSERT INTO cells_members (account, role, kind, quota)
VALUES ('operator', 'operator', 'human', 16)
ON CONFLICT (account) DO NOTHING;

GRANT SELECT, INSERT, UPDATE ON cells_pools, cells_members, cells_join_tokens, cells_host_enrollments TO cells_control;
"#
    )
}

pub fn bootstrap_json(
    cfg: &InitConfig,
    created_at: u64,
    ca_fingerprint: &str,
    token_id: &str,
) -> Value {
    let controller = controller_url(&cfg.domain);
    let portal = portal_url(&cfg.domain);
    let init_sql = postgres_init_sql(&cfg.domain, &cfg.region, &cfg.pool);

    json!({
        "schema_version": 1,
        "mode": cfg.mode.as_str(),
        "domain": cfg.domain,
        "region": cfg.region,
        "pool": cfg.pool,
        "created_at": created_at,
        "addresses": {
            "controller_url": controller,
            "portal_url": portal,
            "controller_listen": "0.0.0.0:8443",
            "portal_listen": "127.0.0.1:8080"
        },
        "tls": {
            "min_version": "TLSv1.3",
            "max_version": "TLSv1.3",
            "key_exchange": ["X25519MLKEM768"],
            "alpn": ["bitop-cells/1", "bitop-cells-data/1"],
            "client_auth": "required_pinned_ca",
            "ca_fingerprint": ca_fingerprint
        },
        "postgres": {
            "database": "bitop_cells",
            "role": "cells_control",
            "ssl_mode": "verify-full",
            "init_sql": init_sql
        },
        "initial_admin": {
            "account": "operator",
            "role": "operator",
            "approval_endpoint": "POST /v1/admin/hosts/{host}/approve"
        },
        "initial_members": [
            {
                "account": "operator",
                "role": "operator",
                "kind": "human",
                "quota": 16
            },
            {
                "account": "member-template",
                "role": "member",
                "kind": "human",
                "quota": 4
            }
        ],
        "initial_pools": [
            {
                "name": cfg.pool,
                "region": cfg.region,
                "trust": "private",
                "default_arch": "amd64",
                "runtimes": ["microvm", "container"]
            }
        ],
        "join_token_id": token_id
    })
}

pub fn controller_systemd_unit(cfg: &InitConfig) -> String {
    format!(
        r#"[Unit]
Description=Bitop Cells control-plane controller ({domain})
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=cells-control
Group=cells-control
StateDirectory=bitop-cells-controller
StateDirectoryMode=0700
Environment=CELLS_DOMAIN={domain}
Environment=CELLS_REGION={region}
Environment=CELLS_POOL={pool}
Environment=CELLS_LISTEN=0.0.0.0:8443
Environment=CELLS_TLS_MIN_VERSION=TLSv1.3
Environment=CELLS_TLS_KEY_EXCHANGE=X25519MLKEM768
Environment=CREDENTIALS_DIRECTORY=/etc/bitop-cells/identity
Environment=CELLS_PG_DIR=/etc/bitop-cells/database
Environment=CELLS_SITES=/etc/bitop-cells/sites.json
EnvironmentFile=-/etc/bitop-cells/controller.env
ExecStart=/usr/local/libexec/cells-controller
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=on-failure
RestartSec=8
UMask=0077
LimitCORE=0

[Install]
WantedBy=multi-user.target
"#,
        domain = cfg.domain,
        region = cfg.region,
        pool = cfg.pool,
    )
}

pub fn portal_systemd_unit(cfg: &InitConfig) -> String {
    let controller = controller_url(&cfg.domain);
    let portal = portal_url(&cfg.domain);
    format!(
        r#"[Unit]
Description=Bitop Cells operator portal ({domain})
After=network-online.target cells-controller.service
Wants=network-online.target

[Service]
User=cells-portal
Group=cells-portal
StateDirectory=bitop-cells-portal
StateDirectoryMode=0700
Environment=CELLS_PORTAL_URL={portal}
Environment=CELLS_CONTROLLER_URL={controller}
Environment=CELLS_PORTAL_LISTEN=127.0.0.1:8080
Environment=CELLS_REGION={region}
Environment=CELLS_POOL={pool}
Environment=CELLS_TLS_MIN_VERSION=TLSv1.3
Environment=CELLS_TLS_KEY_EXCHANGE=X25519MLKEM768
Environment=CREDENTIALS_DIRECTORY=/etc/bitop-cells/portal-identity
EnvironmentFile=-/etc/bitop-cells/portal.env
ExecStart=/usr/local/libexec/cells-portal
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=on-failure
RestartSec=8
UMask=0077
LimitCORE=0

[Install]
WantedBy=multi-user.target
"#,
        domain = cfg.domain,
        region = cfg.region,
        pool = cfg.pool,
    )
}

pub fn k8s_values_yaml(cfg: &InitConfig, ca_fingerprint: &str) -> String {
    let controller = controller_url(&cfg.domain);
    let portal = portal_url(&cfg.domain);
    format!(
        r#"# Helm-compatible values for Bitop Cells control plane
global:
  domain: "{domain}"
  region: "{region}"
  pool: "{pool}"
  tls:
    minVersion: "TLSv1.3"
    keyExchange: "X25519MLKEM768"
    clientAuth: "required_pinned_ca"
    caFingerprint: "{ca_fingerprint}"

controller:
  replicas: 1
  url: "{controller}"
  port: 8443
  image:
    repository: "ghcr.io/bitop-cells/cells-controller"
    tag: "stable"
  securityContext:
    runAsNonRoot: true
    readOnlyRootFilesystem: true
    allowPrivilegeEscalation: false
    capabilities:
      drop:
        - ALL

portal:
  replicas: 1
  url: "{portal}"
  port: 8080
  image:
    repository: "ghcr.io/bitop-cells/cells-portal"
    tag: "stable"
  securityContext:
    runAsNonRoot: true
    readOnlyRootFilesystem: true
    allowPrivilegeEscalation: false
    capabilities:
      drop:
        - ALL

postgres:
  database: "bitop_cells"
  role: "cells_control"
  sslMode: "verify-full"
"#,
        domain = cfg.domain,
        region = cfg.region,
        pool = cfg.pool,
    )
}

pub fn k8s_manifests_yaml(cfg: &InitConfig, ca_fingerprint: &str) -> String {
    let controller = controller_url(&cfg.domain);
    let portal = portal_url(&cfg.domain);
    format!(
        r#"apiVersion: v1
kind: Namespace
metadata:
  name: bitop-cells
  labels:
    app.kubernetes.io/part-of: bitop-cells
    cells.bitop.dev/region: "{region}"
    cells.bitop.dev/pool: "{pool}"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cells-bootstrap-config
  namespace: bitop-cells
data:
  CELLS_DOMAIN: "{domain}"
  CELLS_REGION: "{region}"
  CELLS_POOL: "{pool}"
  CELLS_CONTROLLER_URL: "{controller}"
  CELLS_PORTAL_URL: "{portal}"
  CELLS_TLS_MIN_VERSION: "TLSv1.3"
  CELLS_TLS_KEY_EXCHANGE: "X25519MLKEM768"
  CELLS_CA_FINGERPRINT: "{ca_fingerprint}"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cells-controller
  namespace: bitop-cells
  labels:
    app.kubernetes.io/name: cells-controller
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: cells-controller
  template:
    metadata:
      labels:
        app.kubernetes.io/name: cells-controller
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: controller
          image: ghcr.io/bitop-cells/cells-controller:stable
          ports:
            - name: https
              containerPort: 8443
          envFrom:
            - configMapRef:
                name: cells-bootstrap-config
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
---
apiVersion: v1
kind: Service
metadata:
  name: cells-controller
  namespace: bitop-cells
spec:
  selector:
    app.kubernetes.io/name: cells-controller
  ports:
    - name: https
      port: 8443
      targetPort: https
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cells-portal
  namespace: bitop-cells
  labels:
    app.kubernetes.io/name: cells-portal
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: cells-portal
  template:
    metadata:
      labels:
        app.kubernetes.io/name: cells-portal
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: portal
          image: ghcr.io/bitop-cells/cells-portal:stable
          ports:
            - name: http
              containerPort: 8080
          envFrom:
            - configMapRef:
                name: cells-bootstrap-config
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
---
apiVersion: v1
kind: Service
metadata:
  name: cells-portal
  namespace: bitop-cells
spec:
  selector:
    app.kubernetes.io/name: cells-portal
  ports:
    - name: http
      port: 8080
      targetPort: http
"#,
        domain = cfg.domain,
        region = cfg.region,
        pool = cfg.pool,
    )
}

pub fn worker_json(server_url: &str, ca_fingerprint: &str, enrollment: &HostJoinRequest) -> Value {
    json!({
        "schema_version": 1,
        "server_url": server_url,
        "ca_fingerprint": ca_fingerprint,
        "tls": {
            "min_version": "TLSv1.3",
            "max_version": "TLSv1.3",
            "key_exchange": ["X25519MLKEM768"],
            "alpn": ["bitop-cells/1"]
        },
        "approval_state": "pending_approval",
        "approval_endpoint": format!("POST /v1/admin/hosts/{}/approve", enrollment.host),
        "enrollment_request": enrollment.to_json()
    })
}

pub fn worker_systemd_unit(server_url: &str, enrollment: &HostJoinRequest) -> String {
    let kvm_directive = if enrollment.capabilities.iter().any(|c| c == "microvm") {
        "DeviceAllow=/dev/kvm rw\n"
    } else {
        "PrivateDevices=yes\n"
    };
    let capabilities_csv = enrollment.capabilities.join(",");
    format!(
        r#"[Unit]
Description=Bitop Cells worker agent ({host} / {region} / {pool})
After=network-online.target
Wants=network-online.target

[Service]
User=cells-worker
Group=cells-worker
StateDirectory=bitop-cells-worker
StateDirectoryMode=0700
Environment=CELLS_SERVER_URL={server_url}
Environment=CELLS_HOST={host}
Environment=CELLS_REGION={region}
Environment=CELLS_ZONE={zone}
Environment=CELLS_POOL={pool}
Environment=CELLS_ARCH={arch}
Environment=CELLS_CAPABILITIES={capabilities_csv}
Environment=CELLS_WORKER_CONFIG=/etc/bitop-cells/worker.json
Environment=CELLS_TLS_MIN_VERSION=TLSv1.3
Environment=CELLS_TLS_KEY_EXCHANGE=X25519MLKEM768
ExecStart=/usr/local/libexec/cells-agent serve --config /etc/bitop-cells/worker.json
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
{kvm_directive}RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=on-failure
RestartSec=8
UMask=0077
LimitCORE=0

[Install]
WantedBy=multi-user.target
"#,
        host = enrollment.host,
        region = enrollment.region,
        zone = enrollment.zone,
        pool = enrollment.pool,
        arch = enrollment.arch,
    )
}

pub fn mode_artifacts(
    cfg: &InitConfig,
    ca_fingerprint: &str,
) -> (&'static str, Vec<(&'static str, String)>) {
    match cfg.mode {
        BootstrapMode::Systemd => (
            "systemd",
            vec![
                ("cells-controller.service", controller_systemd_unit(cfg)),
                ("cells-portal.service", portal_systemd_unit(cfg)),
            ],
        ),
        BootstrapMode::K8s => (
            "k8s",
            vec![
                ("values.yaml", k8s_values_yaml(cfg, ca_fingerprint)),
                ("manifests.yaml", k8s_manifests_yaml(cfg, ca_fingerprint)),
            ],
        ),
    }
}
