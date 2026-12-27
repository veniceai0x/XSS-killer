from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path


@dataclass
class BrowserResult:
    confirmed: bool
    screenshot_name: str | None = None
    error: str | None = None


class BrowserValidator:
    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir)

    def validate(self, body: str, canary: str, scan_id: str) -> BrowserResult:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return BrowserResult(False, error="Playwright is not installed; reflection evidence is still available")
        safe_scan_id = re.sub(r"[^A-Za-z0-9_-]", "", scan_id) or "local"
        filename = f"{uuid.uuid4().hex}.png"
        relative = f"{safe_scan_id}/{filename}"
        destination = self.root_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with sync_playwright() as playwright:
                launch_options = {"headless": True, "args": ["--no-sandbox"]}
                executable_path = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH")
                if executable_path:
                    launch_options["executable_path"] = executable_path
                browser = playwright.chromium.launch(**launch_options)
                context = browser.new_context()
                page = context.new_page()
                page.route("**/*", lambda route: route.abort())
                page.set_content(body, wait_until="load")
                page.wait_for_timeout(500)
                value = page.evaluate("window.__xss_killer_canary || null")
                confirmed = value == canary
                if confirmed:
                    page.screenshot(path=str(destination), full_page=True)
                browser.close()
            return BrowserResult(confirmed, relative if confirmed else None)
        except Exception as exc:
            return BrowserResult(False, error=f"Browser validation failed: {exc}")
