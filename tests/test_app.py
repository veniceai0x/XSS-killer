import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from xss_killer.app import make_app_server
from xss_killer.lab import start_lab


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.lab, cls.lab_thread = start_lab(port=0)
        cls.lab_base = f"http://127.0.0.1:{cls.lab.server_port}"
        cls.app = make_app_server(port=0, root_dir=Path(cls.temp_dir.name))
        cls.app_thread = threading.Thread(target=cls.app.serve_forever, daemon=True)
        cls.app_thread.start()
        cls.app_base = f"http://127.0.0.1:{cls.app.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.app.shutdown()
        cls.app.server_close()
        cls.app_thread.join()
        cls.lab.shutdown()
        cls.lab.server_close()
        cls.lab_thread.join()
        cls.temp_dir.cleanup()

    def post_scan(self, data: dict) -> tuple[int, dict]:
        request = Request(
            self.app_base + "/api/scans",
            data=json.dumps(data).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_authorization_confirmation_is_required(self) -> None:
        status, body = self.post_scan({"target": self.lab_base, "mode": "passive", "confirm_authorization": False})
        self.assertEqual(status, 400)
        self.assertIn("authorization", body["error"])

    def test_external_target_is_rejected(self) -> None:
        status, body = self.post_scan({"target": "https://example.com", "mode": "passive", "confirm_authorization": True})
        self.assertEqual(status, 400)
        self.assertIn("loopback", body["error"])

    def test_gui_is_served_on_loopback(self) -> None:
        with urlopen(self.app_base + "/") as response:
            body = response.read().decode()
        self.assertIn("XSS Killer Local", body)

    def test_passive_scan_api_returns_discovered_endpoints(self) -> None:
        status, body = self.post_scan({
            "target": self.lab_base,
            "mode": "passive",
            "confirm_authorization": True,
            "browser_validation": False,
            "max_pages": 10,
            "max_depth": 2,
        })
        self.assertEqual(status, 202)
        report_id = body["id"]
        report = None
        for _ in range(50):
            with urlopen(self.app_base + f"/api/reports/{report_id}") as response:
                report = json.loads(response.read())
            if report["status"] != "running":
                break
            time.sleep(0.1)
        self.assertEqual(report["status"], "completed")
        self.assertGreater(report["summary"]["endpoints"], 0)


if __name__ == "__main__":
    unittest.main()
