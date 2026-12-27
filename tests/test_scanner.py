import unittest
from urllib.parse import urlsplit

from xss_killer.browser import BrowserResult
from xss_killer.lab import start_lab
from xss_killer.safety import Origin
from xss_killer.scanner import ActiveScanner, Crawler, SafeFetcher, ScanError


class RejectingBrowser:
    def validate(self, body: str, canary: str, scan_id: str) -> BrowserResult:
        return BrowserResult(False)


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lab, cls.lab_thread = start_lab(port=0)
        cls.base = f"http://127.0.0.1:{cls.lab.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.lab.shutdown()
        cls.lab.server_close()
        cls.lab_thread.join()

    def setUp(self) -> None:
        self.fetcher = SafeFetcher(Origin.from_url(self.base), min_interval=0)
        self.crawler = Crawler(self.fetcher, max_pages=30, max_depth=2, max_js=10)

    def test_crawl_discovers_forms_hidden_fields_and_javascript_endpoints(self) -> None:
        result = self.crawler.crawl(self.base)
        paths = {urlsplit(endpoint.url).path for endpoint in result.endpoints}
        self.assertIn("/search", paths)
        self.assertIn("/safe-search", paths)
        self.assertIn("/profile", paths)
        self.assertIn("/api/echo", paths)
        self.assertGreaterEqual(result.js_files_analyzed, 1)
        profile = next(endpoint for endpoint in result.endpoints if urlsplit(endpoint.url).path == "/profile" and endpoint.method == "POST")
        self.assertTrue(any(parameter.name == "token" and parameter.hidden for parameter in profile.parameters))

    def test_active_scan_finds_reflected_and_stored_but_not_escaped_xss(self) -> None:
        crawled = self.crawler.crawl(self.base)
        scanner = ActiveScanner(self.fetcher, scan_id="test", max_requests=200)
        findings, errors = scanner.scan(crawled.endpoints)
        paths = {urlsplit(finding.url).path for finding in findings}
        self.assertIn("/search", paths)
        self.assertIn("/profile", paths)
        self.assertNotIn("/safe-search", paths)
        self.assertNotIn("/api/echo", paths)
        self.assertTrue(all(finding.payload for finding in findings))
        self.assertIsInstance(errors, list)

    def test_escaped_response_is_not_reported_and_findings_are_deduplicated(self) -> None:
        crawled = self.crawler.crawl(self.base)
        scanner = ActiveScanner(self.fetcher, RejectingBrowser(), scan_id="test", max_requests=200)
        findings, errors = scanner.scan(crawled.endpoints)
        paths = {urlsplit(finding.url).path for finding in findings}
        self.assertNotIn("/safe-search", paths)
        keys = [(finding.method, finding.url, finding.parameter, finding.location) for finding in findings]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertIsInstance(errors, list)

    def test_custom_payload_requires_canary(self) -> None:
        crawled = self.crawler.crawl(self.base)
        scanner = ActiveScanner(self.fetcher, scan_id="test", max_requests=200)
        with self.assertRaises(ScanError):
            scanner.scan(crawled.endpoints, ["<script>alert(1)</script>"])


if __name__ == "__main__":
    unittest.main()
