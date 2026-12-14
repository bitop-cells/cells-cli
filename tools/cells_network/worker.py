"""Temporary project network helper. The launcher supplies all addressing and policy."""

import asyncio
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import time
from pathlib import Path

GATEWAY = "192.0.2.1"
GUEST = "192.0.2.2"
PROXY = 3128
DENIED = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"
PRIVATE = (
    "local",
    "localhost",
    "localdomain",
    "internal",
    "lan",
    "home.arpa",
    "arpa",
    "bitop.dev",
    "ts.net",
    "onion",
    "invalid",
    "test",
    "example",
)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def require(ok):
    if not ok:
        raise ValueError("invalid network request")


def destination(head):
    require(len(head) <= 4096 and head.endswith(b"\r\n\r\n"))
    line, *headers = head[:-4].decode("ascii").split("\r\n")
    match = re.fullmatch(r"CONNECT ([A-Za-z0-9.-]{1,253}):443 HTTP/1\.[01]", line)
    require(match)
    name = match[1].lower()
    labels = name.split(".")
    require(len(labels) >= 2 and all(LABEL.fullmatch(s) for s in labels))
    require(labels[-1].isalpha() and len(labels[-1]) >= 2)
    require(
        not any(name == suffix or name.endswith("." + suffix) for suffix in PRIVATE)
    )
    host = False
    for h in headers:
        k, sep, v = h.partition(":")
        require(sep and re.fullmatch(r"[a-zA-Z0-9-]+", k) and v.isprintable())
        k = k.lower()
        require(k not in ("transfer-encoding", "content-length", "proxy-authorization"))
        if k == "host":
            require(not host and v.strip().lower() in (name, name + ":443"))
            host = True
    return name


def public_address(answers, blocked):
    # Resolve once. Never let the connector perform another hostname lookup.
    require(answers)
    addresses = [ipaddress.IPv4Address(row[4][0]) for row in answers]
    for ip in addresses:
        require(ip.is_global and not ip.is_multicast and not ip.is_reserved)
        require(ip not in ipaddress.ip_network("192.88.99.0/24"))
        require(str(ip) not in blocked and str(ip) != "168.63.129.16")
    return str(addresses[0])


async def egress(reader, writer, blocked):
    try:
        name = destination(await reader.readuntil(b"\r\n\r\n"))
        answers = await asyncio.get_running_loop().getaddrinfo(
            name + ".", 443, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
        addr = public_address(answers, blocked)
        remote = await asyncio.open_connection(
            addr, 443, family=socket.AF_INET, flags=socket.AI_NUMERICHOST
        )
    except (ValueError, OSError, asyncio.LimitOverrunError):
        writer.write(DENIED)
        await writer.drain()
        return None
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    return remote


def dns_reply(packet, service):
    # Single IN question and an optional EDNS0 record. No recursive lookup.
    if not 17 <= len(packet) <= 1232:
        return None
    ident, flags, qd, an, ns, ar = struct.unpack("!6H", packet[:12])
    if flags & ~0x0120 or (qd, an, ns) != (1, 0, 0) or ar > 1:
        return None
    labels, pos = [], 12
    while pos < len(packet) and packet[pos]:
        n = packet[pos]
        if n > 63 or pos + n + 1 >= len(packet):
            return None
        label = packet[pos + 1 : pos + n + 1].lower()
        if not re.fullmatch(rb"[a-z0-9_-]+", label):
            return None
        labels.append(label)
        pos += n + 1
    if not labels or pos > 266 or pos + 5 > len(packet):
        return None
    kind, qclass = struct.unpack("!HH", packet[pos + 1 : pos + 5])
    rest = packet[pos + 5 :]
    if qclass != 1 or (not ar and rest):
        return None
    if ar and (
        len(rest) < 11
        or rest[:3] != b"\0\0)"
        or rest[5:7] != b"\0\0"
        or len(rest) != 11 + int.from_bytes(rest[9:11], "big")
    ):
        return None
    visible = service and b".".join(labels) == service.encode("ascii")
    answer = bool(visible and kind == 1)
    code = 0 if visible else 3
    out = struct.pack(
        "!6H", ident, 0x8400 | (flags & 0x100) | code, 1, int(answer), 0, 0
    )
    out += packet[12 : pos + 5]
    if answer:
        out += struct.pack("!HHHIH", 0xC00C, 1, 1, 0, 4) + socket.inet_aton(GATEWAY)
    return out


class DNS(asyncio.DatagramProtocol):
    def __init__(self, service, valid):
        self.service = service
        self.valid = valid

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, peer):
        if peer[0] == GUEST and self.valid():
            out = dns_reply(packet, self.service)
            if out:
                self.transport.sendto(out, peer)


async def copy(reader, writer, limit):
    while limit:
        block = await asyncio.wait_for(reader.read(min(32768, limit)), 45)
        if not block:
            if writer.can_write_eof():
                writer.write_eof()
            return
        limit -= len(block)
        writer.write(block)
        await asyncio.wait_for(writer.drain(), 10)
    raise ValueError("stream budget exceeded")


async def relay(reader, writer, open_peer):
    peer = None
    try:
        peer = await asyncio.wait_for(open_peer(reader, writer), 10)
        if peer:
            rx, tx = peer
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(copy(reader, tx, 32 << 20))
                tasks.create_task(copy(rx, writer, 128 << 20))
    except (OSError, ValueError, asyncio.IncompleteReadError, ExceptionGroup):
        pass
    finally:
        if peer:
            peer[1].close()
        writer.close()


def valid(c):
    try:
        base = Path(c["record"])
        pid = Path("/proc") / str(c["pid"])
        if (
            base.resolve(strict=True) != base
            or time.time() >= c["until"]
            or (base / "deleting").exists()
            or not 0 <= time.time() - Path("lease").stat().st_mtime <= 18
            or not any(
                line.endswith(f"/bitop-cell-{c['id']}.service")
                for line in (pid / "cgroup").read_text().splitlines()
            )
            or (pid / "ns/net").stat().st_ino != c["ns"]
        ):
            return False
        record = json.loads((base / "record.json").read_bytes())
        return (
            record["id"] == c["id"]
            and record["generation"] == c["generation"]
            and record["spec"]["network"] == "private"
            and record["expires_at"] == c["expires_at"] >= c["until"]
        )
    except (OSError, KeyError, ValueError, TypeError):
        return False


async def serve(c, role):
    require(role in ("tap", "internet"))
    require((os.stat("/proc/self/ns/net").st_ino == c["ns"]) == (role == "tap"))
    require(valid(c))
    running = set()
    servers = []

    def bind(connect, guest=False):
        def handle(reader, writer):
            if (
                len(running) >= 24
                or (guest and writer.get_extra_info("peername")[0] != GUEST)
                or not valid(c)
            ):
                writer.close()
                return
            task = asyncio.create_task(relay(reader, writer, connect))
            running.add(task)
            task.add_done_callback(running.discard)

        return handle

    if role == "internet":
        require(c["internet"])
        servers.append(
            await asyncio.start_unix_server(
                bind(lambda r, w: egress(r, w, c["blocked"])),
                "internet.sock",
                limit=4096,
            )
        )
    else:
        if c["internet"]:
            servers.append(
                await asyncio.start_server(
                    bind(
                        lambda r, w: asyncio.open_unix_connection("internet.sock"), True
                    ),
                    GATEWAY,
                    PROXY,
                )
            )
        if c["incoming"]:
            servers.append(
                await asyncio.start_unix_server(
                    bind(lambda r, w: asyncio.open_connection(GUEST, c["incoming"])),
                    "receive.sock",
                )
            )
        if c["outgoing"]:
            servers.append(
                await asyncio.start_server(
                    bind(lambda r, w: asyncio.open_unix_connection("send.sock"), True),
                    GATEWAY,
                    c["outgoing"],
                )
            )
        dns, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: DNS(c["service"], lambda: valid(c)), local_addr=(GATEWAY, 53)
        )
    Path(role + ".ready").touch()
    while valid(c):
        await asyncio.sleep(0.25)
    # Exiting closes active streams as well as listeners.
    if role == "tap":
        dns.close()
    for server in servers:
        server.close()
    for task in list(running):
        task.cancel()


if __name__ == "__main__":
    asyncio.run(serve(json.loads(sys.argv[1]), sys.argv[2]))
