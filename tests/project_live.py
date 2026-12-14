"""Explicit operator trial. Requires an empty pilot, three new Cells and outbound HTTPS."""

import argparse
import contextlib
import hashlib
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STACK = ROOT / "tests/stack"
sys.path[:0] = [str(ROOT / "tools/cells_network"), str(ROOT / "src/preview")]
import app
from project import HOSTS, Project, require
from run import controller, resolve


def remove(ctl, ref):
    reply = ctl("delete", ref)
    require(
        reply["id"] == ref.split("@")[0]
        and reply["disk_removed"]
        and reply["unit_removed"]
    )
    print("PASS disk and unit removed", ref)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--ctl", required=True)
    parser.add_argument("--ca", required=True, type=Path)
    args = parser.parse_args()
    require(b"PRIVATE KEY" not in args.ca.read_bytes())
    ctl = controller(args.ctl)
    refs = {}

    def run(role, cmd):
        reply = ctl("exec", refs[role], cmd)
        if reply["exit_code"] != 0:
            raise RuntimeError(f"{role} check failed: {cmd[:65]}")
        return reply["output"].strip()

    def upload(role, path, name):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        require(
            ctl("upload", refs[role], str(path.resolve()), name)["sha256"] == digest
        )

    def refused(role, port):
        run(role, f"! timeout 2 bash -c 'true <>/dev/tcp/192.0.2.1/{port}'")

    def check_page(count):
        network.check()
        reply = ctl("fetch", refs["web"], "3000")
        require(reply["id"] == refs["web"].split("@")[0])
        require(reply["body"] == f"<!doctype html><h1>Orders: {count}</h1>")
        network.check()
        with app.isolated(headless=True) as page:
            app.show(page, reply["body"])
            title = page.frame_locator("iframe").locator("h1").inner_text()
            require(title == f"Orders: {count}")
            print("PASS offline browser preview", title)

    require(ctl("list") == [])
    with contextlib.ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        password = folder / "pass"
        password.write_text(secrets.token_hex(24))
        for role, host in zip(("db", "api", "web"), (HOSTS[0], HOSTS[1], HOSTS[0])):
            name = "trial-" + secrets.token_hex(5)
            cell = ctl(
                "--host",
                host,
                "run",
                name,
                "--image",
                "ubuntu",
                "--class",
                "micro",
                "--arch",
                "amd64",
                "--network",
                "private",
                "--ttl",
                "600",
            )
            require(cell["name"] == name and re.fullmatch("c-[0-9a-f]{32}", cell["id"]))
            ref = cell["id"] + "@1"
            stack.callback(remove, ctl, ref)
            require(cell["host"] == host and cell["generation"] == 1)
            refs[role] = ref
            print("Created", role, host, ref)
        nodes = resolve(ctl, [k + "=" + v for k, v in refs.items()])
        for role in nodes:
            upload(role, args.ca, "ca.pem")
            upload(role, STACK / "setup.sh", "setup.sh")
            if role != "web":
                upload(role, password, "pass")
            if role != "db":
                upload(role, STACK / "server.py", "server.py")
        password.unlink()
        with Project(ctl, "shop", nodes, [], seconds=240) as bootstrap:
            for role in nodes:
                run(role, f"bash setup.sh {role} >setup.log 2>&1 </dev/null &")
            for target in (
                "169.254.169.254:443",
                "127.0.0.1:443",
                "control.bitop.dev:443",
                "10.0.0.1:443",
                "example.com:80",
            ):
                line = run(
                    "web",
                    f"exec 5<>/dev/tcp/192.0.2.1/3128; printf 'CONNECT {target} HTTP/1.1\\r\\n\\r\\n' >&5;head -1 <&5",
                )
                require(line == "HTTP/1.1 403 Forbidden")
            run("web", 'test -z "$(awk \'$2=="00000000"\' /proc/net/route)"')
            print(
                "PASS no default route, metadata, loopback, private, control and wrong port denied"
            )
            pending = set(nodes)
            while pending:
                bootstrap.check()
                for role in sorted(pending):
                    state = run(
                        role,
                        "if test -f failed;then echo failed;elif test -f ready;then echo ready;fi",
                    )
                    if state == "failed":
                        print(run(role, "tail -c 600 setup.log"))
                        raise RuntimeError(role + " setup failed")
                    if state == "ready":
                        print("PASS signed Ubuntu packages over CONNECT", role)
                        pending.remove(role)
                if pending:
                    time.sleep(2)
        for role in nodes:
            refused(role, 3128)
        print("PASS proxy withdrawn on all three guests")
        with Project(
            ctl,
            "shop",
            nodes,
            [("web", "api", 8000), ("api", "db", 5432)],
            internet=[],
            seconds=150,
        ) as network:
            for role, target in (("web", "api"), ("api", "db")):
                run(
                    role,
                    f"getent ahostsv4 {target}.shop.cells.internal | grep -q '^192.0.2.1 '",
                )
                run(role, f"! getent ahostsv4 {target}.other.cells.internal")
                refused(role, 3128)
            run("web", "! getent ahostsv4 db.shop.cells.internal")
            refused("web", 5432)
            refused("db", 8000)
            print(
                "PASS authorized DNS, other project hidden, frontend to DB and reverse denied"
            )
            for role in ("api", "web"):
                run(role, f"python3 server.py {role} >server.log 2>&1 </dev/null &")
            time.sleep(1)
            check_page(1)
            run(
                "db",
                "/usr/lib/postgresql/16/bin/psql -h /work/pgdata -U postgres -v ON_ERROR_STOP=1 -c 'INSERT INTO orders VALUES (2)'",
            )
            check_page(2)
        for role, target, port in [("web", "api", 8000), ("api", "db", 5432)]:
            run(role, f"! getent ahostsv4 {target}.shop.cells.internal")
            refused(role, port)
        print("PASS DNS and both connections withdrawn while guests remain running")
    require(ctl("list") == [])
    print("PASS empty fleet")


if __name__ == "__main__":
    main()
