import os
import tempfile
import unittest
from pathlib import Path

from xss_killer.browser import BrowserValidator


@unittest.skipUnless(os.environ.get("XSS_KILLER_RUN_BROWSER_TESTS") == "1", "Set XSS_KILLER_RUN_BROWSER_TESTS=1 with Chromium installed")
class BrowserValidatorTests(unittest.TestCase):
    def test_execution_confirmation_and_screenshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = BrowserValidator(Path(temp_dir)).validate(
                "<html><body><script>window.__xss_killer_canary='canary-123'</script></body></html>",
                "canary-123",
                "test",
            )
            self.assertTrue(result.confirmed, result.error)
            self.assertIsNotNone(result.screenshot_name)
            screenshot = Path(temp_dir) / result.screenshot_name
            self.assertGreater(screenshot.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
