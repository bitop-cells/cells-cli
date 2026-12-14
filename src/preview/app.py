"""Embedded by cells-ctl. One self-contained page for a reviewed application."""
import html
import json
import os
import sys
import time
from contextlib import contextmanager
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

ORIGIN = "https://preview.invalid/"
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-DNS-Prefetch-Control": "off",
    "Content-Security-Policy": (
        "sandbox allow-scripts; default-src 'none'; style-src 'unsafe-inline'; "
        "script-src 'unsafe-inline'; img-src data:; font-src data:; "
        "connect-src 'none'; worker-src 'none'; frame-src 'none'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "Permissions-Policy": (
        "camera=(), microphone=(), geolocation=(), display-capture=(), "
        "clipboard-read=(), clipboard-write=(), fullscreen=(), payment=(), "
        "usb=(), serial=(), hid=(), bluetooth=(), publickey-credentials-get=()"
    ),
}

# The untrusted document is parsed only inside the opaque sandbox. A trusted
# outer page keeps the operator warning visible and prevents top navigation.
def document(body):
    return (
        '<!doctype html><meta charset="utf-8"><title>Cells · Offline preview</title>'
        '<style>body{margin:0;display:flex;flex-direction:column;height:100vh;'
        'font:14px system-ui;background:#101926;color:#fff}header{padding:12px 16px}'
        'iframe{border:0;width:100%;flex:1;background:white}</style>'
        '<header><b>Bitop Cells</b> · Offline preview · Never enter credentials</header>'
        '<iframe sandbox="allow-scripts" title="Application preview" srcdoc="'
        + html.escape(body, quote=True)
        + '"></iframe>'
    )


@contextmanager
def isolated(headless=False):
    with TemporaryDirectory(prefix="cells-preview-") as home, sync_playwright() as pw:
        env = {k: os.environ[k] for k in (
            "PATH", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"
        ) if k in os.environ}
        env.update(HOME=home, TMPDIR=home)
        browser = pw.chromium.launch(
            headless=headless,
            channel="chrome" if sys.platform == "darwin" and not headless else None,
            chromium_sandbox=True,
            timeout=8000,
            env=env,
            args=[
                "--disable-background-networking",
                "--disable-extensions",
                "--disable-quic",
                "--disable-sync",
                "--disable-breakpad",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--host-resolver-rules=MAP * ~NOTFOUND",
                "--proxy-server=http://offline.invalid:9",
                "--proxy-bypass-list=<-loopback>",
            ],
        )
        try:
            context = browser.new_context(
                offline=True, service_workers="block", accept_downloads=False,
                permissions=[], no_viewport=not headless,
            )
            context.set_default_timeout(4000)
            context.route_web_socket("**/*", lambda ws: ws.close())
            context.add_init_script("""
                for (const k of ["RTCPeerConnection", "webkitRTCPeerConnection",
                                 "RTCDataChannel", "WebTransport", "Worker",
                                 "SharedWorker", "showOpenFilePicker",
                                 "showSaveFilePicker", "showDirectoryPicker"]) {
                    Object.defineProperty(window, k, {value: undefined});
                }
                for (const k of ["clipboard", "mediaDevices", "geolocation", "usb",
                                 "bluetooth", "serial", "hid", "serviceWorker"]) {
                    Object.defineProperty(Navigator.prototype, k, {value: undefined});
                }
                for (const k of ["drop", "dragover", "paste"]) {
                    addEventListener(k, e => {e.preventDefault(); e.stopImmediatePropagation()}, true);
                }
            """)
            page = context.new_page()
            page.on("filechooser", lambda chooser: chooser.set_files([]))
            page.on("download", lambda download: download.cancel())
            context.on("page", lambda other: other.close() if other != page else None)
            yield page
        finally:
            browser.close()


def show(page, body):
    allowed = True

    def respond(route):
        nonlocal allowed
        req = route.request
        if (allowed and req.url == ORIGIN and req.method == "GET"
                and req.is_navigation_request() and req.frame == page.main_frame):
            allowed = False
            return route.fulfill(
                headers=HEADERS, content_type="text/html; charset=utf-8", body=document(body)
            )
        return route.abort("blockedbyclient")

    page.context.route("**/*", respond)
    page.goto(ORIGIN, wait_until="commit")


def main(headless=False):
    parent = os.getppid()
    with isolated(headless) as page:
        # Only the supervisor can send the document. Never print guest bytes.
        print("ready", flush=True)
        raw = sys.stdin.buffer.read()
        if not raw:  # Failed or expired fetch. Leave both context managers.
            return 0
        payload = json.loads(raw)
        deadline = payload["until_ms"] / 1000
        stop = time.monotonic() + min(60, payload["left_ms"] / 1000)

        def active():
            return time.time() < deadline and time.monotonic() < stop and os.getppid() == parent

        if not active() or page.is_closed():
            return 1
        show(page, payload["body"])
        while active() and not page.is_closed():
            try:
                remaining = min(stop - time.monotonic(), deadline - time.time())
                if remaining <= 0:
                    break
                page.wait_for_timeout(min(100, remaining * 1000))
            except Exception:
                if not page.is_closed():
                    raise
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        # Browser errors can contain the document or private local paths.
        sys.exit(1)
