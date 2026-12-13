"""Opt-in: run on three dedicated, empty, trusted pilot hosts only."""
import json
import os
import secrets
import subprocess

ctl = os.environ.get("CTL", "cells-ctl")


def command(*args, reject=False):
    result = subprocess.run([ctl, *args], capture_output=True, text=True, timeout=100)
    if reject:
        assert result.returncode == 2, args
        return json.loads(result.stderr)
    assert result.returncode == 0, (args, result.stderr)
    return json.loads(result.stdout)


prefix = "check-" + secrets.token_hex(4)
hosts = command("hosts")
assert len(hosts) == 3 and all(h["accepting"] and h["available"] == h["pool"] for h in hosts)
assert command("list") == []
cells = []
drained = None


def run(suffix, *options):
    cell = command("run", prefix + suffix, "--ttl", "180", *options)
    cells.append(cell)
    assert cell["state"] == "running"
    print(cell["host"], cell["id"], cell["image"], flush=True)
    return cell["id"]


try:
    drained = hosts[0]["host"]
    command("host", "drain", drained)
    guest = run("-ubuntu", "--class", "small", "--image", "ubuntu")
    assert cells[-1]["host"] != drained
    assert "Ubuntu 24.04" in command("exec", guest, "head -1 /etc/os-release")["output"]
    command("host", "resume", drained)
    drained = None
    web = run("-web", "--class", "nano", "--network", "private")
    result = command("exec", web, "mkdir /www; echo hello >/www/index.html; httpd -h /www -p 8080")
    assert result["exit_code"] == 0
    assert command("fetch", web, "8080")["body"] == "hello\n"
    compute = run("-compute", "--cpu", "2", "--memory", "1Gi", "--disk", "2Gi")
    assert len({c["host"] for c in cells}) == 3
    assert command("exec", compute, "grep -c processor /proc/cpuinfo")["output"] == "2\n"
    assert command("run", prefix + "-compute", reject=True)["error"] == "name in use"
    assert command("run", prefix + "-full", "--class", "medium", reject=True)["error"] == "no_eligible_hosts"
    assert {c["id"] for c in command("list")} == {c["id"] for c in cells}
    assert command("stats", web)["host_tasks"] > 0
    assert command("stop", guest)["state"] == "stopped"
    assert command("start", guest)["generation"] == 2
finally:
    if drained:
        command("host", "resume", drained)
    for c in cells:
        deleted = command("delete", c["id"])
        assert deleted["disk_removed"] and deleted["unit_removed"]
assert command("list") == []
assert all(h["available"] == h["pool"] for h in command("hosts"))
print("PASS: drain, placement, three simultaneous microVMs, guest HTTP, admission, restart, cleanup")
