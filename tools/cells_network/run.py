"""Operator pilot. Attach a bounded network to specific existing private generations."""

import argparse
import json
import re
import subprocess
import time
from pathlib import Path

from project import Project, label, require


def controller(binary):
    root = Path.home() / ".config/bitop-cells/link"

    def ctl(*args):
        require(all((root / name).is_file() for name in ("v2", "enabled")))
        return json.loads(
            subprocess.check_output(
                [binary, "--json", *args], timeout=8 if args[0] == "status" else 105
            )
        )

    return ctl


def resolve(ctl, cells):
    nodes = {}
    for item in cells:
        name, ref = item.split("=", 1)
        require(label(name) and name not in nodes)
        require(re.fullmatch("c-[a-f0-9]{32}@[1-9][0-9]{0,19}", ref))
        cell = ctl("status", ref)
        require(ref == f"{cell['id']}@{cell['generation']}")
        nodes[name] = cell
    return nodes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctl", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--cell", action="append", metavar="NAME=ID@GEN", required=True)
    parser.add_argument("--allow", action="append", metavar="FROM:TO:PORT", default=[])
    parser.add_argument("--block", action="append", metavar="IPV4", default=[])
    parser.add_argument(
        "--private-only", action="store_true", help="Disable the public CONNECT proxy"
    )
    args = parser.parse_args()
    ctl = controller(args.ctl)
    edges = []
    for item in args.allow:
        src, dst, port = item.split(":")
        edges.append((src, dst, int(port)))
    nodes = resolve(ctl, args.cell)
    with Project(
        ctl,
        args.project,
        nodes,
        edges,
        seconds=args.seconds,
        blocked=args.block,
        internet=[] if args.private_only else None,
    ) as network:
        print(
            json.dumps(
                {
                    "expires_at": network.until,
                    "dns": "192.0.2.1",
                    "https_proxy": None
                    if args.private_only
                    else "http://192.0.2.1:3128",
                    "services": {k: v["service"] for k, v in network.nodes.items()},
                }
            ),
            flush=True,
        )
        while time.time() < network.until:
            if network.failed.wait(0.25):
                raise SystemExit("Project connection lost")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
