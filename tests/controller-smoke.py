"""Opt-in, on an enrolled v2 test fleet, using exactly one disposable Cell."""
import json
import os
import secrets
import subprocess

ctl = os.environ.get("CTL", "cells-ctl")


def invoke(*args, reject=False):
    proc = subprocess.run([ctl, *args], text=True, capture_output=True, timeout=105)
    assert proc.returncode == (2 if reject else 0), (args[0], proc.returncode, proc.stderr)
    return json.loads(proc.stderr if reject else proc.stdout)


overview = invoke("overview")
assert overview["api_version"] == 2 and overview["authority"] == "postgres"
assert all(h.get("transport") == "mTLS/TLS1.3/X25519MLKEM768" for h in overview["hosts"])
cursor = str(overview["last_seq"])
name = "ledger-" + secrets.token_hex(5)
nonce = secrets.token_hex(16)
host = overview["hosts"][0]
site = host["site"]
assert set(site) == {"region", "zone", "pool", "arch", "trust"}
bad = invoke("run", name, "--region", "definitely-not-a-site", reject=True)
assert "placement filters" in bad["error"]
flags = [item for key, value in site.items() for item in ("--" + key, value)]
created = invoke("request", nonce, "run", name, "--image", "ubuntu", "--ttl", "150", *flags)
identity = created["id"]
try:
    assert created["request_id"] == nonce
    assert next(h for h in overview["hosts"] if h["host"] == created["host"])["site"] == site
    record = invoke("operation", nonce)
    assert record["id"] == identity and record["state"] == "ok"
    duplicate = invoke("request", nonce, "run", name + "-duplicate", reject=True)
    assert "already recorded" in duplicate["error"]
    mark = secrets.token_hex(16)
    code = f"echo {mark} > state"
    assert invoke("exec", identity + "@1", code)["exit_code"] == 0
    assert invoke("stop", identity + "@1")["state"] == "stopped"
    assert invoke("start", identity + "@1")["generation"] == 2
    stale = invoke("delete", identity + "@1", reject=True)
    assert "stale Cell generation" in stale["error"]
    assert invoke("exec", identity + "@2", "cat state")["output"].strip() == mark
    assert invoke("status", identity)["state"] == "running"
finally:
    deleted = invoke("delete", identity)
    assert deleted["unit_removed"] and deleted["disk_removed"]
events = invoke("events", cursor)
assert sum(row["request_id"] == nonce for row in events) == 1
assert mark not in json.dumps(events)
assert any(row["verb"] == "delete" and row["state"] == "ok" and row["id"] == identity for row in events)
assert all(cell["id"] != identity for cell in invoke("list"))
print("PASS: PostgreSQL, duplicate suppression, generation fencing, redacted history and cleanup")
