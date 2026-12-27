from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

INDEX_PAGE = """<!doctype html>
<html>
<head><title>XSS Killer Lab</title><script src="/static/app.js" defer></script></head>
<body>
<h1>Intentionally vulnerable lab</h1>
<p>This application is only for local defensive testing.</p>
<nav><a href="/search?q=hello">Search</a> <a href="/safe-search?q=hello">Safe search</a> <a href="/profile">Profile</a></nav>
<form action="/search" method="get">
  <label>Search <input name="q" value="hello"></label>
  <button type="submit">Search</button>
</form>
<form action="/profile" method="post">
  <input type="hidden" name="token" value="lab-hidden-token">
  <label>Name <input name="name" value="alice"></label>
  <button type="submit">Save profile</button>
</form>
</body>
</html>"""

APP_JS = """
async function sendEcho() {
  const data = new FormData();
  data.append("username", "alice");
  data.append("token", "hidden-from-html");
  await fetch("/api/echo", {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-Lab-Token": "header-token"},
    body: JSON.stringify({name: "alice", role: "user"})
  });
}
sendEcho();
"""


class LabHandler(BaseHTTPRequestHandler):
    server_version = "XSSKillerLab/1.0"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send(200, INDEX_PAGE)
        elif parsed.path == "/search":
            query = parse_qs(parsed.query).get("q", [""])[0]
            body = f"<!doctype html><html><body><h1>Search</h1><div id=\"result\">{query}</div></body></html>"
            self._send(200, body)
        elif parsed.path == "/safe-search":
            query = parse_qs(parsed.query).get("q", [""])[0]
            body = f"<!doctype html><html><body><h1>Search</h1><div id=\"result\">{html.escape(query, quote=True)}</div></body></html>"
            self._send(200, body)
        elif parsed.path == "/profile":
            name = self.server.store.get("name", "")
            body = f"<!doctype html><html><body><h1>Profile</h1><div id=\"name\">{name}</div><a href=\"/\">Home</a></body></html>"
            self._send(200, body)
        elif parsed.path == "/static/app.js":
            self._send(200, APP_JS, "text/javascript; charset=utf-8")
        elif parsed.path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /profile\n", "text/plain; charset=utf-8")
        elif parsed.path == "/sitemap.xml":
            self._send(200, "<?xml version=\"1.0\"?><urlset><url><loc>http://127.0.0.1/search?q=hello</loc></url></urlset>", "application/xml")
        else:
            self._send(404, "<!doctype html><html><body><h1>Not found</h1></body></html>")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        if parsed.path == "/profile":
            form = parse_qs(raw)
            self.server.store["name"] = form.get("name", [""])[0]
            self.server.store["token"] = form.get("token", [""])[0]
            self._send(303, "", headers={"Location": "/profile"})
        elif parsed.path == "/api/echo":
            try:
                data = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                data = parse_qs(raw)
            self._send(200, json.dumps({"echo": data}), "application/json; charset=utf-8")
        else:
            self._send(404, "<!doctype html><html><body><h1>Not found</h1></body></html>")

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8", headers: dict[str, str] | None = None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


def make_lab_server(host: str = "127.0.0.1", port: int = 8081) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("The lab can bind only to loopback")
    server = ThreadingHTTPServer((host, port), LabHandler)
    server.store = {}
    return server


def start_lab(host: str = "127.0.0.1", port: int = 8081) -> tuple[ThreadingHTTPServer, threading.Thread]:
    server = make_lab_server(host, port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread
