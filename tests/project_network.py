"""Offline project network boundary tests. No worker access or public DNS."""

import asyncio
import socket
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/cells_network"))
import project
import worker

NAME = "db.store.cells.internal"


def query(name=NAME, kind=1):
    return (
        struct.pack("!6H", 23, 256, 1, 0, 0, 0)
        + b"".join(bytes([len(s)]) + s.encode() for s in name.split("."))
        + struct.pack("!BHH", 0, kind, 1)
    )


def head(host, headers=""):
    return f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{headers}\r\n".encode()


def records(*ips):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]


class Boundaries(unittest.TestCase):
    def test_project(self):
        nodes = ["web", "api", "db"]
        edges = [("web", "api", 8000), ("api", "db", 5432)]
        plan = project.policy("store", nodes, edges, ["web"])
        self.assertEqual(plan["api"]["service"], NAME)
        self.assertEqual(plan["web"]["outgoing"], 8000)
        self.assertFalse(plan["db"]["internet"])
        self.assertIsNone(plan["db"]["service"])
        self.assertTrue(project.policy("store", nodes, [], None)["web"]["internet"])
        for extra in [
            ("web", "db", 5432),
            ("api", "api", 8000),
            ("db", "web", 80),
            ("db", "outside", 8080),
            ("db", "web", 3128),
            ("db", "web", 65536),
        ]:
            with self.assertRaises(ValueError):
                project.policy("store", nodes, edges + [extra], [])

    def test_assignment(self):
        c = {
            "id": "c-" + "1" * 32,
            "host": project.HOSTS[0],
            "generation": 1,
            "network": "private",
            "state": "running",
            "expires_at": 12345,
        }
        project.check_node(c, c)
        for k, v in {
            "id": "other",
            "host": "other",
            "generation": 2,
            "state": "stopped",
            "network": "none",
            "expires_at": 12346,
        }.items():
            with self.assertRaises(ValueError):
                project.check_node(c, dict(c, **{k: v}))

    def test_dns(self):
        for name in [NAME, NAME.upper()]:
            r = worker.dns_reply(query(name), NAME)
            self.assertEqual(r[7], 1)
            self.assertTrue(
                r.endswith(b"\0" * 4 + b"\0\4" + socket.inet_aton(worker.GATEWAY))
            )
        self.assertEqual(worker.dns_reply(query(kind=28), NAME)[3], 0)
        for other in ["db.other.cells.internal", "unknown", "localhost", "example.com"]:
            self.assertEqual(worker.dns_reply(query(other), NAME)[3], 3)
        self.assertEqual(worker.dns_reply(query(), None)[3], 3)
        for pkt in [
            query()[:-1],
            query() + b"extra",
            b"",
            query()[:12] + b"\xc0\x0c\0\1\0\1",
        ]:
            self.assertIsNone(worker.dns_reply(pkt, NAME))

    def test_proxy(self):
        self.assertEqual(worker.destination(head("Example.Org")), "example.org")
        for host in [
            "127.0.0.1",
            "localhost",
            "localhost.localdomain",
            "control.bitop.dev",
            "metadata.google.internal",
            "a.ts.net",
            "foo.local",
            "[::1]",
            "a/b.net",
            "ip:80",
            "abc..org",
            "10.1",
            "bitop.dev.",
            "single",
        ]:
            with self.assertRaises(ValueError, msg=host):
                worker.destination(head(host))
        for extra in [
            "Host: other.org\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Length: 2\r\n",
            "x" * 4100,
        ]:
            with self.assertRaises(ValueError):
                worker.destination(head("example.org", extra))

    def test_mixed_or_sensitive_addresses(self):
        for ip in [
            "127.0.0.1",
            "100.64.0.1",
            "172.31.0.1",
            "192.168.2.2",
            "10.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.1.1.1",
            "192.0.2.2",
            "198.18.0.2",
            "203.0.113.1",
            "240.0.0.1",
            "1.1.1.1",
            "168.63.129.16",
        ]:
            with self.assertRaises(ValueError, msg=ip):
                worker.public_address(records("8.8.8.8", ip), ["1.1.1.1"])


class Proxy(unittest.IsolatedAsyncioTestCase):
    async def test_one_lookup_and_literal_only(self):
        loop = asyncio.get_running_loop()
        reader, writer = asyncio.StreamReader(), Mock(drain=AsyncMock())
        reader.feed_data(head("example.com"))
        with (
            patch.object(loop, "getaddrinfo", return_value=records("1.1.1.1")) as dns,
            patch.object(
                asyncio, "open_connection", new=AsyncMock(return_value=("a", "b"))
            ) as dial,
        ):
            self.assertEqual(await worker.egress(reader, writer, []), ("a", "b"))
            dns.assert_awaited_once()
            dial.assert_awaited_once_with(
                "1.1.1.1", 443, family=socket.AF_INET, flags=socket.AI_NUMERICHOST
            )
            reader.feed_data(head("example.com"))
            with patch.object(loop, "getaddrinfo", return_value=records("127.0.0.1")):
                self.assertIsNone(await worker.egress(reader, writer, []))
            self.assertEqual(dial.await_count, 1)
            writer.write.assert_called_with(worker.DENIED)


class Lifetime(unittest.TestCase):
    def test_pin_before_staging(self):
        from run import resolve

        cid = "c-" + "1" * 32
        ctl = Mock(return_value={"id": cid, "generation": 2})
        self.assertEqual(resolve(ctl, ["db=" + cid + "@2"])["db"]["generation"], 2)
        for invalid in [cid, cid + "@1", cid + "@02", "other@2", cid + "@0"]:
            with self.assertRaises(ValueError):
                resolve(ctl, ["db=" + invalid])

    def test_loss_closes_tunnels_without_renewing(self):
        net = project.Project.__new__(project.Project)
        net.failed = project.threading.Event()
        net.stop = Mock()
        net.stop.wait.return_value = False
        net.processes = [Mock(), Mock()]
        net.check = Mock(side_effect=ValueError("stale generation"))
        net.heartbeat = Mock()
        with patch.object(project, "close") as close:
            net.watch()
            self.assertTrue(net.failed.is_set())
            self.assertEqual(close.call_count, 2)
            net.heartbeat.assert_not_called()

    def test_worker_expiry_and_deleting_marker(self):
        import json
        import tempfile
        from unittest.mock import MagicMock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            record = {
                "id": "c-" + "2" * 32,
                "generation": 1,
                "spec": {"network": "private"},
                "expires_at": 160,
            }
            (root / "record.json").write_text(json.dumps(record))
            cell = dict(record, pid=4, ns=23, record=str(root), until=140)
            proc, lease = MagicMock(), MagicMock()
            group = "/bitopcells.slice/bitop-cell-" + cell["id"] + ".service"
            proc.__truediv__.return_value = proc
            proc.read_text.return_value = group
            proc.stat.return_value.st_ino = 23
            lease.stat.return_value.st_mtime = 100
            paths = {str(root): root, "/proc": proc, "lease": lease}
            with (
                patch.object(worker, "Path", side_effect=paths.__getitem__),
                patch.object(worker.time, "time", return_value=110),
            ):
                self.assertTrue(worker.valid(cell))
                for key, value in (
                    ("ns", 24),
                    ("generation", 2),
                    ("until", 110),
                    ("expires_at", 161),
                ):
                    self.assertFalse(worker.valid(dict(cell, **{key: value})))
                lease.stat.return_value.st_mtime = 91
                self.assertFalse(worker.valid(cell))
                lease.stat.return_value.st_mtime = 105
                (root / "deleting").touch()
                self.assertFalse(worker.valid(cell))


if __name__ == "__main__":
    unittest.main()
