"""Run only from the ignored Rust test, against its disposable loopback listener."""

import json
import re
import sys

from playwright.sync_api import Error, sync_playwright


def exercise(browser, fixture):
    port, token = fixture["port"], fixture["token"]
    assert type(port) is int and 1024 <= port <= 65535
    assert re.fullmatch("[0-9a-f]{32}", token)
    origin = f"http://127.0.0.1:{port}"
    url = f"{origin}/{token}"
    requests = []

    def guard(route):
        request = route.request
        if (
            request.url != url
            or request.method != "GET"
            or not request.is_navigation_request()
        ):
            requests.append("unexpected")
            return route.abort()
        requests.append("cookie" if "cookie" in request.all_headers() else "clean")
        route.continue_()

    def new_context():
        context = browser.new_context(service_workers="block")
        context.set_default_timeout(4000)
        context.route("**/*", guard)
        return context

    dirty = new_context()
    dirty.add_cookies([{"name": "fixture", "value": "1", "url": origin}])
    assert dirty.new_page().goto(url).status == 403
    dirty.close()
    assert requests == ["cookie"]

    clean = new_context()
    page = clean.new_page()
    response = page.goto(url)
    assert response.status == 200
    assert response.headers["content-type"] == "text/plain; charset=utf-8"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    policy = response.headers["content-security-policy"].split("; ")
    assert {"sandbox", "default-src 'none'", "frame-ancestors 'none'"} <= set(policy)
    assert page.locator("body").text_content() == fixture["body"]
    assert page.locator("script, img").count() == 0
    assert page.evaluate("window.ran === undefined")
    assert requests == ["cookie", "clean"]
    try:
        clean.new_page().goto(url)
    except Error as exc:
        assert "net::ERR_CONNECTION_REFUSED" in str(exc)
    else:
        raise AssertionError("replay succeeded")
    clean.close()
    assert requests == ["cookie", "clean", "clean"]


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Browser checks require Python assertions")
    try:
        with sync_playwright() as pw:
            chromium = pw.chromium.launch(timeout=8000)
            exercise(chromium, json.load(sys.stdin))
            chromium.close()
    except Exception as exc:
        # Playwright exceptions include the address and path. Report only the line.
        import traceback

        frames = traceback.extract_tb(exc.__traceback__)
        line = next(f.lineno for f in reversed(frames) if f.filename == __file__)
        sys.exit(f"Preview browser check failed at line {line} ({type(exc).__name__})")
