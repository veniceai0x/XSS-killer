from __future__ import annotations

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .browser import BrowserValidator
from .models import ScanReport, utc_now
from .safety import Origin, UnsafeTarget, normalize_target
from .scanner import ActiveScanner, Crawler, SafeFetcher

STATIC_DIR = Path(__file__).parent / "static"


class ScanBusy(RuntimeError):
    pass


def validate_scan_config(data: dict) -> dict:
    if data.get("confirm_authorization") is not True:
        raise UnsafeTarget("Explicit authorization confirmation is required")
    try:
        target = normalize_target(str(data.get("target", "")))
    except (UnsafeTarget, ValueError) as exc:
        raise UnsafeTarget(str(exc)) from exc
    mode = data.get("mode", "full")
    if mode not in {"passive", "active", "full"}:
        raise UnsafeTarget("Mode must be passive, active, or full")
    try:
        max_pages = int(data.get("max_pages", 50))
        max_depth = int(data.get("max_depth", 3))
        max_requests = int(data.get("max_requests", 100))
    except (TypeError, ValueError) as exc:
        raise UnsafeTarget("Scan limits must be integers") from exc
    if not 1 <= max_pages <= 200 or not 1 <= max_depth <= 5 or not 1 <= max_requests <= 500:
        raise UnsafeTarget("Scan limits are outside the allowed ranges")
    custom_payloads = data.get("custom_payloads", [])
    if not isinstance(custom_payloads, list) or len(custom_payloads) > 20:
        raise UnsafeTarget("Custom payloads must be a list of at most 20 entries")
    for payload in custom_payloads:
        if not isinstance(payload, str) or not payload or len(payload) > 500:
            raise UnsafeTarget("Each custom payload must be a non-empty string of at most 500 characters")
        if mode in {"active", "full"} and "__CANARY__" not in payload:
            raise UnsafeTarget("Every custom payload must contain the __CANARY__ placeholder")
    return {
        "target": target,
        "mode": mode,
        "max_pages": max_pages,
        "max_depth": max_depth,
        "max_requests": max_requests,
        "custom_payloads": custom_payloads,
        "browser_validation": data.get("browser_validation", True) is True,
    }


class ScanManager:
    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.reports: dict[str, ScanReport] = {}
        self.lock = threading.Lock()
        self.active_id: str | None = None

    def start(self, config: dict) -> str:
        with self.lock:
            if self.active_id is not None:
                raise ScanBusy("Another scan is already running")
            report = ScanReport(
                uuid.uuid4().hex,
                config["target"],
                config["mode"],
                "running",
                utc_now(),
            )
            self.reports[report.id] = report
            self.active_id = report.id
        self._save(report)
        threading.Thread(target=self._run, args=(report, config), daemon=True).start()
        return report.id

    def get_report(self, report_id: str) -> dict | None:
        with self.lock:
            report = self.reports.get(report_id)
            return report.to_dict() if report else None

    def list_reports(self) -> list[dict]:
        with self.lock:
            reports = sorted(self.reports.values(), key=lambda item: item.created_at, reverse=True)
            return [report.to_dict() for report in reports]

    def _run(self, report: ScanReport, config: dict) -> None:
        try:
            origin = Origin.from_url(report.target)
            fetcher = SafeFetcher(origin)
            crawler = Crawler(fetcher, config["max_pages"], config["max_depth"])
            crawled = crawler.crawl(report.target)
            report.pages_crawled = crawled.pages_crawled
            report.js_files_analyzed = crawled.js_files_analyzed
            report.endpoints = crawled.endpoints
            report.errors.extend(crawled.errors)
            if config["mode"] in {"active", "full"}:
                validator = BrowserValidator(self.root_dir) if config["browser_validation"] else None
                scanner = ActiveScanner(fetcher, validator, report.id, config["max_requests"])
                findings, errors = scanner.scan(report.endpoints, config["custom_payloads"])
                report.findings = findings
                report.errors.extend(errors)
            report.requests_made = fetcher.requests_made
            report.status = "completed"
        except Exception as exc:
            report.status = "failed"
            report.errors.append(str(exc))
        finally:
            report.completed_at = utc_now()
            with self.lock:
                self.active_id = None
            self._save(report)

    def _save(self, report: ScanReport) -> None:
        destination = self.root_dir / f"{report.id}.json"
        temporary = destination.with_suffix(".tmp")
        temporary.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        temporary.replace(destination)


class AppHandler(BaseHTTPRequestHandler):
    server_version = "XSSKiller/0.1"

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/":
            self._serve_static("index.html")
        elif path.startswith("/static/"):
            self._serve_static(path.removeprefix("/static/"))
        elif path == "/api/reports":
            self._send_json(200, self.server.manager.list_reports())
        elif path.startswith("/api/reports/"):
            report_id = path.removeprefix("/api/reports/")
            report = self.server.manager.get_report(report_id)
            if report is None:
                self._send_json(404, {"error": "Report not found"})
            else:
                self._send_json(200, report)
        elif path.startswith("/results/"):
            self._serve_result(path.removeprefix("/results/"))
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/scans":
            self._send_json(404, {"error": "Not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 1_000_000:
                raise ValueError("Request body is too large")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            config = validate_scan_config(data)
            report_id = self.server.manager.start(config)
            self._send_json(202, {"id": report_id, "status": "running"})
        except ScanBusy as exc:
            self._send_json(409, {"error": str(exc)})
        except (UnsafeTarget, ValueError, json.JSONDecodeError) as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})

    def _serve_static(self, name: str) -> None:
        candidate = (STATIC_DIR / name).resolve()
        if STATIC_DIR.resolve() not in candidate.parents or not candidate.is_file():
            self._send_json(404, {"error": "Not found"})
            return
        content_types = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
        self._serve_file(candidate, content_types.get(candidate.suffix, "application/octet-stream"))

    def _serve_result(self, name: str) -> None:
        root = self.server.manager.root_dir.resolve()
        candidate = (root / name).resolve()
        if root not in candidate.parents or candidate.suffix != ".png" or not candidate.is_file():
            self._send_json(404, {"error": "Not found"})
            return
        self._serve_file(candidate, "image/png")

    def _serve_file(self, path: Path, content_type: str) -> None:
        payload = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: int, data: object) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


def make_app_server(host: str = "127.0.0.1", port: int = 8080, root_dir: Path | str = "results") -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("The GUI can bind only to loopback")
    server = ThreadingHTTPServer((host, port), AppHandler)
    server.manager = ScanManager(Path(root_dir))
    return server
