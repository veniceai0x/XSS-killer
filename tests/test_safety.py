import unittest

from xss_killer.safety import Origin, UnsafeTarget, ensure_same_origin, normalize_target


class SafetyTests(unittest.TestCase):
    def test_loopback_ip_is_allowed(self) -> None:
        self.assertEqual(normalize_target("127.0.0.1:8081"), "http://127.0.0.1:8081/")

    def test_localhost_is_allowed(self) -> None:
        self.assertEqual(normalize_target("http://localhost:8080/search"), "http://localhost:8080/search")

    def test_external_host_is_rejected(self) -> None:
        with self.assertRaises(UnsafeTarget):
            normalize_target("https://example.com")

    def test_credentials_are_rejected(self) -> None:
        with self.assertRaises(UnsafeTarget):
            normalize_target("http://user:pass@127.0.0.1:8080/")

    def test_invalid_port_is_rejected(self) -> None:
        with self.assertRaises(UnsafeTarget):
            normalize_target("http://127.0.0.1:not-a-port/")

    def test_same_origin_check_rejects_other_loopback_port(self) -> None:
        origin = Origin.from_url("http://127.0.0.1:8080/")
        with self.assertRaises(UnsafeTarget):
            ensure_same_origin("http://127.0.0.1:8081/", origin)

    def test_same_origin_check_allows_original_origin(self) -> None:
        origin = Origin.from_url("http://127.0.0.1:8080/")
        self.assertEqual(ensure_same_origin("http://127.0.0.1:8080/search?q=1", origin), "http://127.0.0.1:8080/search?q=1")


if __name__ == "__main__":
    unittest.main()
