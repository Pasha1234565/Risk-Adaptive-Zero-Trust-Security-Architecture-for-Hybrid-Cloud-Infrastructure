"""Optional browser smoke test for a local, synthetic demo database.

Install Playwright and Chromium separately, then run
python scripts/check_access_flows.py 8764
against a running instance. Writes two synthetic access events.
"""

import shutil
import sys

from playwright.sync_api import expect, sync_playwright


def check(port: int) -> None:
    base = f"http://127.0.0.1:{port}"
    errors = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(base_url=base, viewport={"width": 1440, "height": 900})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("response", lambda r: errors.append(r.url) if r.status >= 400 else None)
        page.goto("/login")
        page.click('[data-email="analyst@hybridcloud.io"]')
        page.click("#login-btn")
        page.wait_for_selector("#zones button")
        page.goto("/access")
        page.wait_for_selector("#resource-select option", state="attached")
        page.select_option("#resource-select", index=0)
        page.click("#evaluate-btn")
        page.click("#comparison button")
        page.select_option("#threat-select", "malicious")
        page.click("#evaluate-btn")
        expect(page.locator("#comparison .delta").first).to_contain_text("BLOCK")
        page.click("#comparison button")
        expect(page.locator(".delta")).to_have_count(0)

        page.goto("/")
        page.click('[data-key="private"]')
        page.click('[data-key="BLOCK"]')
        expect(page.locator("#route-detail")).to_contain_text("p95")
        page.click("#route-detail a")
        page.wait_for_selector(".detail-row")
        page.goto("/evaluation")
        expect(page.locator("#policy-comparison meter")).to_have_count(4)

        page.set_viewport_size({"width": 390, "height": 844})
        page.goto("/")
        page.wait_for_selector("#zones button")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.click("#menu-btn")
        expect(page.locator(".sidebar")).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator(".sidebar")).to_be_hidden()
        page.click("#logout-btn")
        page.wait_for_url(f"{base}/login")
        page.click('[data-email="dev@hybridcloud.io"]')
        page.click("#login-btn")
        page.wait_for_selector("#scope-note")
        page.goto("/evaluation")
        expect(page.locator("#run-evaluation")).to_have_count(0)
        expect(page.locator("#policy-comparison meter")).to_have_count(4)
        browser.close()
    assert not errors, errors


if __name__ == "__main__":
    check(int(sys.argv[1]))
