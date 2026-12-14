"""Playwright proof for the embedded operator viewer. Uses no guest or listener."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "preview"))
import app

BODY = """
<!doctype html><meta charset="utf-8">
<style>button { color: rgb(0, 132, 45) }</style>
<button id="test">Click</button>
<form action="https://example.invalid/form"><input name="a" value="1"></form>
<img src="https://example.invalid/image">
<a href="https://example.invalid/frame" id="nav">Link</a>
<a href="https://example.invalid/escape" target="_top" id="escape">Escape</a>
<script>
window.count = 0;
document.querySelector('button').onclick = e => e.target.textContent = ++count + ' ✓';
window.results = [];
for (const read of [
    () => parent.document, () => localStorage, () => document.cookie,
    () => new RTCPeerConnection(), () => new Worker("data:,postMessage(1)")
]) {
    try { read(); results.push('allowed') }
    catch { results.push('denied') }
}
window.popup = !!open("https://example.invalid/popup");
window.fetchResult = fetch("https://example.invalid/get").then(() => false, () => true);
document.forms[0].submit();
</script>
<!-- Content must never break out of the outer document -->
</iframe><script>window.escaped = true;</script>
"""


def test(headless=True):
    with app.isolated(headless) as page:
        finished = []
        blocked = []
        downloads = []
        page.context.on("requestfinished", lambda req: finished.append(req.url))
        page.context.on("requestfailed", lambda req: blocked.append((req.url, req.failure)))
        page.on("download", lambda _: downloads.append(True))
        app.show(page, BODY)
        page.locator("header").wait_for()
        assert page.evaluate("window.escaped === undefined")
        assert page.locator("iframe").get_attribute("sandbox") == "allow-scripts"
        frame = page.frames[1]
        button = frame.locator("#test")
        button.click()
        assert button.inner_text() == "1 ✓"
        assert button.evaluate("e => getComputedStyle(e).color") == "rgb(0, 132, 45)"
        assert frame.evaluate("window.origin") == "null"
        assert frame.evaluate("window.fetchResult")
        assert frame.evaluate("window.results") == ["denied"] * 5
        assert not frame.evaluate("window.popup")
        assert frame.evaluate("typeof WebTransport") == "undefined"
        assert frame.evaluate("typeof navigator.serviceWorker") == "undefined"
        assert frame.evaluate("typeof navigator.mediaDevices") == "undefined"
        assert frame.evaluate("typeof navigator.clipboard") == "undefined"
        assert not page.context.cookies()
        frame.locator("#escape").click()
        frame.locator("#nav").click()
        page.wait_for_timeout(100)
        assert page.url == app.ORIGIN
        assert frame.url in ("about:srcdoc", "chrome-error://chromewebdata/")
        assert len(page.context.pages) == 1
        assert not downloads
        assert finished == [app.ORIGIN]
        assert ("https://example.invalid/image", "csp") in blocked
        print("PASS: isolated inline interaction, opaque origin, no storage, popup, external navigation or network response.")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Browser checks require assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headed", action="store_true", help="run the visible operator browser")
    headed = parser.parse_args().headed
    test(headless=not headed)
    print("PASS: headed browser closed." if headed else "PASS: headless browser closed.")
