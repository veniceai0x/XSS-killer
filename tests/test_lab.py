import unittest
from urllib.parse import quote
from urllib.request import Request, urlopen

from xss_killer.lab import start_lab


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server, cls.thread = start_lab(port=0)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_index_contains_hidden_field_and_script(self) -> None:
        with urlopen(self.base + "/") as response:
            body = response.read().decode()
        self.assertIn('type="hidden" name="token"', body)
        self.assertIn('/static/app.js', body)

    def test_search_reflects_unescaped_input(self) -> None:
        payload = '<img src=x onerror="window.__xss_killer_canary=1">'
        with urlopen(self.base + "/search?q=" + quote(payload)) as response:
            body = response.read().decode()
        self.assertIn(payload, body)

    def test_safe_search_escapes_input(self) -> None:
        payload = '<script>window.__xss_killer_canary=1</script>'
        with urlopen(self.base + "/safe-search?q=" + quote(payload)) as response:
            body = response.read().decode()
        self.assertNotIn(payload, body)
        self.assertIn("&lt;script&gt;", body)

    def test_profile_stores_submitted_name(self) -> None:
        request = Request(
            self.base + "/profile",
            data=b"name=stored-user&token=lab-hidden-token",
            method="POST",
        )
        with urlopen(request) as response:
            body = response.read().decode()
        self.assertIn("stored-user", body)


if __name__ == "__main__":
    unittest.main()
