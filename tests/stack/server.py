"""Fixed test app, run inside the two application guests only."""

import http.client
import http.server
import os
import subprocess
import sys
from pathlib import Path

API = sys.argv[1] == "api"


def order_count():
    if API:
        result = subprocess.check_output(
            [
                "/usr/lib/postgresql/16/bin/psql",
                "-XAtw",
                "-h",
                "db.shop.cells.internal",
                "-U",
                "app",
                "-d",
                "postgres",
                "-c",
                "select count(*) from orders",
            ],
            env=dict(os.environ, PGPASSWORD=Path("pass").read_text()),
            timeout=3,
        )
        return int(result)
    connection = http.client.HTTPConnection("api.shop.cells.internal", 8000, timeout=3)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("API failed")
        return int(response.read(32))
    finally:
        connection.close()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            return self.send_error(404)
        count = order_count()
        body = str(count) if API else f"<!doctype html><h1>Orders: {count}</h1>"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain" if API else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode("ascii"))


http.server.HTTPServer(("192.0.2.2", 8000 if API else 3000), Handler).serve_forever()
