"""Operator-side, ephemeral project networks for private Firecracker Cells."""

import contextlib
import hashlib
import ipaddress
import json
import re
import secrets
import shlex
import subprocess as sp
import tempfile
import threading
import time
from pathlib import Path

from worker import PROXY, require

HOSTS = ("bitop-coder-01-lan", "bitop-coder-02-lan")
SSH = [
    "ssh",
    "-T",
    "-oBatchMode=yes",
    "-oStrictHostKeyChecking=yes",
    "-oConnectTimeout=5",
    "-oServerAliveInterval=3",
    "-oServerAliveCountMax=2",
    "-oControlPath=none",
    "-oForwardAgent=no",
    "-oForwardX11=no",
]


def remote(host, command, data=b""):
    require(host in HOSTS)
    return (
        sp.check_output(
            [*SSH, "-oClearAllForwardings=yes", host, command], input=data, timeout=12
        )
        .decode()
        .strip()
    )


def label(s):
    return isinstance(s, str) and re.fullmatch(r"[a-z](?:[a-z0-9-]{0,29}[a-z0-9])?", s)


def policy(project, nodes, edges, internet):
    require(label(project) and 1 <= len(nodes) <= 4 and all(map(label, nodes)))
    require(internet is None or set(internet) <= set(nodes))
    plan = {
        name: {
            "incoming": None,
            "outgoing": None,
            "service": None,
            "internet": internet is None or name in internet,
        }
        for name in nodes
    }
    for source, target, port in edges:
        require(source != target and source in plan and target in plan)
        require(type(port) is int and 1024 <= port <= 65535 and port != PROXY)
        require(not plan[source]["outgoing"] and not plan[target]["incoming"])
        plan[source].update(outgoing=port, service=f"{target}.{project}.cells.internal")
        plan[target]["incoming"] = port
    return plan


def namespace(c):
    host, cid = c["host"], c["id"]
    require(host in HOSTS and re.fullmatch("c-[0-9a-f]{32}", cid))
    unit = f"bitop-cell-{cid}.service"
    result = remote(
        host,
        f"""set -eu
test "$(id -un)" = nick
test "$(hostname)" = {host[:-4]}
test "$(findmnt -no FSTYPE /run)" = tmpfs
pid=$(systemctl show -p MainPID --value {unit})
test "$pid" -gt 1
grep -Fq '/{unit}' /proc/$pid/cgroup
net=$(sudo -n stat -Lc %i /proc/$pid/ns/net)
test "$net" != "$(stat -Lc %i /proc/self/ns/net)"
sudo -n nsenter --net=/proc/$pid/ns/net -- ip -4 addr show dev celltap | grep -Fq '192.0.2.1/30'
echo "$pid $net" """,
    )
    return tuple(map(int, result.split()))


def unit(name, props, command):
    args = [
        "sudo",
        "-n",
        "systemd-run",
        "--quiet",
        "--collect",
        "--service-type=exec",
        "--expand-environment=no",
        "--unit",
        name,
    ]
    for prop in [
        "User=nick",
        "NoNewPrivileges=yes",
        "PrivateDevices=yes",
        "PrivateTmp=yes",
        "ProtectHome=tmpfs",
        "ProtectSystem=strict",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes",
        "RestrictNamespaces=yes",
        "UMask=0077",
        "RestrictAddressFamilies=AF_UNIX AF_INET",
        "LimitCORE=0",
        "TimeoutStopSec=2",
        "MemoryMax=96M",
        "TasksMax=16",
        "CPUQuota=30%",
        *props,
    ]:
        args += ["-p", prop]
    return shlex.join([*args, "--", *command])


def retire(host, root):
    require(re.fullmatch("cells-net-[a-f0-9]{16}", root))
    remote(
        host,
        f"""set -eu
cd /
for part in tap internet keep; do
 u={root}-$part.service
 if [ "$(systemctl show -p LoadState --value "$u")" != not-found ]; then
   sudo -n systemctl stop "$u" || test "$(systemctl show -p LoadState --value "$u")" = not-found
 fi
 test "$(systemctl show -p ActiveState --value "$u")" = inactive
done
test ! -e /run/{root}""",
    )
    print("Removed", host, root, flush=True)


def stage(stack, c):
    host, root = c["host"], "cells-net-" + secrets.token_hex(8)
    folder = "/run/" + root
    c["pid"], c["ns"] = namespace(c)
    c["record"] = "/home/nick/.local/share/bitop-cells/managed-v1/" + c["id"]
    ttl = c["until"] - int(time.time())
    require(10 < ttl <= 600)
    remote(host, f"test ! -e {folder}")
    stack.callback(retire, host, root)
    keeper = unit(
        root + "-keep",
        [
            "PrivateNetwork=yes",
            "CapabilityBoundingSet=",
            "RuntimeDirectory=" + root,
            "RuntimeDirectoryMode=0700",
            f"RuntimeMaxSec={ttl + 15}",
        ],
        ["/usr/bin/sleep", str(ttl + 14)],
    )
    source = Path(__file__).with_name("worker.py").read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    cmds = [
        "set -eu",
        keeper,
        f"cd {folder}",
        'test "$(stat -c %a:%U .)" = 700:nick',
        "umask 077",
        "cat >worker.py",
        f"echo '{digest}  worker.py' | sha256sum -c - >/dev/null",
        "touch lease",
    ]
    roles = ["tap"] + (["internet"] if c["internet"] else [])
    for role in roles:
        props = [
            f"RuntimeMaxSec={ttl}",
            "WorkingDirectory=" + folder,
            "ReadWritePaths=" + folder,
            "BindReadOnlyPaths=" + c["record"],
        ]
        if role == "tap":
            props += [
                f"NetworkNamespacePath=/proc/{c['pid']}/ns/net",
                "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
                "AmbientCapabilities=CAP_NET_BIND_SERVICE",
                "IPAddressDeny=any",
                "IPAddressAllow=192.0.2.0/30",
            ]
        else:
            props += [
                "CapabilityBoundingSet=",
                "IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8",
                "IPAddressAllow=127.0.0.53/32",
            ]
        cmds.append(
            unit(
                root + "-" + role,
                props,
                [
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    "worker.py",
                    json.dumps(c, separators=(",", ":")),
                    role,
                ],
            )
        )
        cmds.append(
            f"for i in $(seq 1 30); do test ! -f {role}.ready || break; sleep .1; done; test -f {role}.ready"
        )
    remote(host, "\n".join(cmds), source)
    return folder, [root + "-" + role for role in roles]


def close(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except sp.TimeoutExpired:
            process.kill()
            process.wait()


def tunnel(stack, host, flag, value):
    require(host in HOSTS)
    process = sp.Popen(
        [*SSH, "-oExitOnForwardFailure=yes", "-N", flag, value, host],
        stdin=sp.DEVNULL,
        stdout=sp.DEVNULL,
    )
    stack.callback(close, process)
    return process


def check_node(cell, state):
    for field in ("id", "generation", "expires_at", "host"):
        require(state[field] == cell[field])
    require(state["network"] == "private" and state["state"] == "running")


class Project:
    """Own the lifetime of DNS, proxy and tunnels together. Cells belong to the caller."""

    def __init__(
        self, ctl, name, nodes, edges, *, internet=None, seconds=300, blocked=()
    ):
        require(type(seconds) is int and 30 <= seconds <= 600)
        self.ctl = ctl
        self.edges = list(edges)
        plan = policy(name, nodes, self.edges, internet)
        require(len({c["id"] for c in nodes.values()}) == len(nodes))
        self.until = min(
            int(time.time()) + seconds, *(c["expires_at"] for c in nodes.values())
        )
        self.nodes = {}
        for key, cell in nodes.items():
            check_node(cell, cell)
            require(
                cell["host"] in HOSTS and re.fullmatch("c-[a-f0-9]{32}", cell["id"])
            )
            require(type(cell["generation"]) is int and cell["generation"] > 0)
            require(type(cell["expires_at"]) is int)
            data = {f: cell[f] for f in ("id", "generation", "host", "expires_at")}
            self.nodes[key] = dict(
                data,
                **plan[key],
                until=self.until,
                blocked=[str(ipaddress.IPv4Address(v)) for v in blocked],
            )
        self.stop = threading.Event()
        self.failed = threading.Event()
        self.paths, self.processes = {}, []
        self.stack = contextlib.ExitStack()

    def heartbeat(self):
        for p in self.processes:
            require(p.poll() is None)
        for name, c in self.nodes.items():
            path, roles = self.paths[name]
            remote(
                c["host"],
                f"cd {path} && "
                + " && ".join(
                    ["systemctl is-active --quiet " + u for u in roles]
                    + ["touch -c lease"]
                ),
            )

    def watch(self):
        while not self.stop.wait(3):
            try:
                self.check()
                self.heartbeat()
            except Exception:  # noqa: BLE001 - every watcher failure must revoke tunnels.
                self.failed.set()
                for p in self.processes:
                    close(p)
                return

    def check(self):
        require(
            not self.failed.is_set()
            and not self.stop.is_set()
            and time.time() < self.until
        )
        for c in self.nodes.values():
            check_node(c, self.ctl("status", c["id"]))

    def __enter__(self):
        try:
            self.check()
            tmp = self.stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
            for name, c in self.nodes.items():
                self.paths[name] = stage(self.stack, c)
            for i, (src, dst, _) in enumerate(self.edges):
                local = f"{tmp}/peer{i}"
                self.processes.append(
                    tunnel(
                        self.stack,
                        self.nodes[dst]["host"],
                        "-L",
                        local + ":" + self.paths[dst][0] + "/receive.sock",
                    )
                )
                for _ in range(50):
                    if Path(local).is_socket():
                        break
                    time.sleep(0.1)
                require(Path(local).is_socket())
                socket = self.paths[src][0] + "/send.sock"
                self.processes.append(
                    tunnel(
                        self.stack, self.nodes[src]["host"], "-R", socket + ":" + local
                    )
                )
                remote(
                    self.nodes[src]["host"],
                    f"for i in $(seq 1 50); do test ! -S {socket} || break; sleep .1; done; test -S {socket}",
                )
            self.heartbeat()
            self.thread = threading.Thread(target=self.watch, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *args):
        self.stop.set()
        self.thread.join(timeout=4)
        self.stack.close()
