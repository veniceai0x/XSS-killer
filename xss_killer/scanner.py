from __future__ import annotations

import json
import re
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .models import Endpoint, Finding, Parameter
from .safety import Origin, UnsafeTarget, ensure_same_origin, is_static_asset, normalize_target


class ScanError(RuntimeError):
    pass


@dataclass
class FetchResult:
    url: str
    status: int
    content_type: str
    body: str
    truncated: bool = False


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    def __init__(self, origin: Origin) -> None:
        self.origin = origin

    def redirect_request(self, req: Request, fp: object, code: int, msg: str, headers: object, newurl: str) -> Request | None:
        try:
            safe_url = ensure_same_origin(newurl, self.origin)
        except UnsafeTarget as exc:
            raise ScanError(str(exc)) from exc
        return super().redirect_request(req, fp, code, msg, headers, safe_url)


class SafeFetcher:
    def __init__(self, origin: Origin, timeout: float = 10, max_bytes: int = 2_000_000, min_interval: float = 0.2) -> None:
        self.origin = origin
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.min_interval = min_interval
        self.opener = build_opener(_SameOriginRedirectHandler(origin))
        self._last_request = 0.0
        self.requests_made = 0

    def fetch(self, url: str, method: str = "GET", data: bytes | None = None, headers: dict[str, str] | None = None) -> FetchResult:
        if method not in {"GET", "POST"}:
            raise ScanError(f"Unsupported active-scan method: {method}")
        safe_url = ensure_same_origin(url, self.origin)
        self._throttle()
        request_headers = {"User-Agent": "XSS-Killer-Local/0.1"}
        request_headers.update(headers or {})
        request = Request(safe_url, data=data, headers=request_headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return self._read_response(response, safe_url, response.status)
        except HTTPError as exc:
            return self._read_response(exc, safe_url, exc.code)
        except UnsafeTarget as exc:
            raise ScanError(str(exc)) from exc
        except (URLError, OSError) as exc:
            raise ScanError(f"Request failed for {safe_url}: {exc}") from exc
        finally:
            self.requests_made += 1

    def _throttle(self) -> None:
        wait = self.min_interval - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

    def _read_response(self, response: object, requested_url: str, status: int) -> FetchResult:
        final_url = getattr(response, "geturl", lambda: requested_url)()
        ensure_same_origin(final_url, self.origin)
        raw = response.read(self.max_bytes + 1)
        truncated = len(raw) > self.max_bytes
        body = raw[: self.max_bytes].decode("utf-8", errors="replace")
        content_type = response.headers.get("Content-Type", "")
        return FetchResult(final_url, status, content_type, body, truncated)


@dataclass
class FormSpec:
    action: str
    method: str
    inputs: list[Parameter] = field(default_factory=list)


@dataclass
class PageSpec:
    links: list[str] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)
    forms: list[FormSpec] = field(default_factory=list)
    hidden_inputs: list[Parameter] = field(default_factory=list)
    data_endpoints: list[str] = field(default_factory=list)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.spec = PageSpec()
        self.current_form: FormSpec | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "form":
            self.current_form = FormSpec(values.get("action", ""), values.get("method", "GET").upper())
        elif tag == "input" and values.get("name"):
            parameter = Parameter(
                values["name"],
                "form",
                values.get("value"),
                values.get("type", "").lower() == "hidden",
            )
            if self.current_form is not None:
                self.current_form.inputs.append(parameter)
            if parameter.hidden:
                self.spec.hidden_inputs.append(parameter)
        elif tag in {"a", "area"} and values.get("href"):
            self.spec.links.append(values["href"])
        elif tag == "script" and values.get("src"):
            self.spec.assets.append(values["src"])
        elif tag == "link" and values.get("href") and "modulepreload" in values.get("rel", "").lower():
            self.spec.assets.append(values["href"])
        for name, value in values.items():
            if name in {"data-url", "data-endpoint", "data-route"} and value:
                self.spec.data_endpoints.append(value)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self.current_form is not None:
            self.spec.forms.append(self.current_form)
            self.current_form = None


@dataclass
class CrawlResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    pages_crawled: int = 0
    js_files_analyzed: int = 0
    errors: list[str] = field(default_factory=list)


def _merge_parameter(endpoint: Endpoint, parameter: Parameter) -> None:
    for existing in endpoint.parameters:
        if existing.name == parameter.name and existing.location == parameter.location:
            if parameter.value is not None and existing.value is None:
                existing.value = parameter.value
            existing.hidden = existing.hidden or parameter.hidden
            existing.sources = list(dict.fromkeys(existing.sources + parameter.sources))
            return
    endpoint.parameters.append(parameter)


def _merge_endpoint(endpoints: list[Endpoint], endpoint: Endpoint) -> None:
    for existing in endpoints:
        if existing.method == endpoint.method and existing.url == endpoint.url:
            existing.sources = list(dict.fromkeys(existing.sources + endpoint.sources))
            for parameter in endpoint.parameters:
                _merge_parameter(existing, parameter)
            return
    endpoints.append(endpoint)


def _url_parameters(url: str, source: str) -> list[Parameter]:
    parts = urlsplit(url)
    parameters: list[Parameter] = []
    for name, values in parse_qs(parts.query, keep_blank_values=True).items():
        parameters.append(Parameter(name, "query", values[0] if values else None, sources=[source]))
    for name in re.findall(r"\{([A-Za-z_][\w-]*)\}", parts.path):
        parameters.append(Parameter(name, "path", sources=[source]))
    for name in re.findall(r":([A-Za-z_][\w-]*)", parts.path):
        parameters.append(Parameter(name, "path", sources=[source]))
    return parameters


def _nearby_parameters(text: str, start: int, source: str) -> list[Parameter]:
    nearby = text[max(0, start - 1000) : start + 1000]
    parameters: list[Parameter] = []
    if "FormData.append" in nearby:
        for name in re.findall(r"FormData\.append\(\s*['\"]([^'\"]+)['\"]", nearby):
            parameters.append(Parameter(name, "form", sources=[source]))
    for match in re.finditer(r"JSON\.stringify\(\s*\{(?P<body>.*?)\}\s*\)", nearby, re.DOTALL):
        for name in re.findall(r"([A-Za-z_][\w-]*)\s*:", match.group("body")):
            parameters.append(Parameter(name, "body", sources=[source]))
    if "setRequestHeader" in nearby or "headers" in nearby:
        for name in re.findall(r"setRequestHeader\(\s*['\"]([^'\"]+)['\"]", nearby):
            parameters.append(Parameter(name, "header", sources=[source]))
        for match in re.finditer(r"headers\s*:\s*\{(?P<headers>.*?)\}", nearby, re.DOTALL):
            for name in re.findall(r"['\"]([A-Za-z0-9_-]+)['\"]\s*:", match.group("headers")):
                parameters.append(Parameter(name, "header", sources=[source]))
    return parameters


def extract_endpoints(text: str, base_url: str, origin: Origin, source: str) -> list[Endpoint]:
    endpoints: list[Endpoint] = []

    def add(url: str, method: str, start: int = 0) -> None:
        if not url or url.startswith(("#", "javascript:", "mailto:", "data:")):
            return
        absolute = urljoin(base_url, url)
        try:
            absolute = ensure_same_origin(absolute, origin)
        except UnsafeTarget:
            return
        absolute = urlunsplit((*urlsplit(absolute)[:4], ""))
        if is_static_asset(absolute):
            return
        method = method.upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            method = "GET"
        parameters = _url_parameters(absolute, source) + _nearby_parameters(text, start, source)
        _merge_endpoint(endpoints, Endpoint(method, absolute, parameters, [source]))

    patterns = [
        (re.compile(r"axios\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE), 2, 1),
        (re.compile(r"(?:api|client)\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE), 2, 1),
        (re.compile(r"XMLHttpRequest\.open\(\s*['\"]([A-Z]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]", re.IGNORECASE), 2, 1),
    ]
    for pattern, url_group, method_group in patterns:
        for match in pattern.finditer(text):
            add(match.group(url_group), match.group(method_group), match.start())
    for match in re.finditer(r"fetch\(\s*['\"]([^'\"]+)['\"]\s*,\s*\{(?P<options>.*?)\}", text, re.DOTALL | re.IGNORECASE):
        method_match = re.search(r"method\s*:\s*['\"]([A-Z]+)['\"]", match.group("options"), re.IGNORECASE)
        add(match.group(1), method_match.group(1) if method_match else "GET", match.start())
    for match in re.finditer(r"fetch\(\s*['\"]([^'\"]+)['\"]\s*\)", text, re.IGNORECASE):
        add(match.group(1), "GET", match.start())
    for match in re.finditer(r"(['\"])(?P<url>(?:https?://|/)[^'\"<>\s]+)\1", text):
        prefix = text[max(0, match.start() - 100) : match.start()].lower()
        method = "GET"
        method_match = re.search(r"method\s*:\s*['\"]([a-z]+)['\"]", prefix)
        if method_match:
            method = method_match.group(1).upper()
        add(match.group("url"), method, match.start())
    if not endpoints:
        for match in re.finditer(r"FormData\.append\(\s*['\"]([^'\"]+)['\"]", text):
            add(base_url, "POST", match.start())
    return endpoints


class Crawler:
    def __init__(self, fetcher: SafeFetcher, max_pages: int = 50, max_depth: int = 3, max_js: int = 50) -> None:
        self.fetcher = fetcher
        self.origin = fetcher.origin
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.max_js = max_js

    def crawl(self, seed: str) -> CrawlResult:
        seed = normalize_target(seed)
        result = CrawlResult()
        queue = deque([(seed, 0)])
        visited: set[str] = set()
        js_queue: deque[str] = deque()
        js_visited: set[str] = set()
        discovery_done = False
        while queue and result.pages_crawled < self.max_pages:
            url, depth = queue.popleft()
            try:
                url = ensure_same_origin(url, self.origin)
            except UnsafeTarget:
                continue
            if url in visited:
                continue
            visited.add(url)
            try:
                response = self.fetcher.fetch(url)
            except ScanError as exc:
                result.errors.append(str(exc))
                continue
            if "html" not in response.content_type.lower():
                continue
            result.pages_crawled += 1
            parser = _PageParser()
            try:
                parser.feed(response.body)
            except Exception as exc:
                result.errors.append(f"HTML parse failed for {url}: {exc}")
            for endpoint in self._form_endpoints(parser.spec, url):
                _merge_endpoint(result.endpoints, endpoint)
            for endpoint in extract_endpoints(response.body, url, self.origin, url):
                _merge_endpoint(result.endpoints, endpoint)
            for link in parser.spec.links + parser.spec.data_endpoints:
                self._enqueue_page(link, url, depth, queue, visited)
            for asset in parser.spec.assets:
                self._enqueue_js(asset, url, js_queue, js_visited)
            if not discovery_done:
                self._discover_index_files(seed, queue, visited)
                discovery_done = True
        while js_queue and result.js_files_analyzed < self.max_js:
            js_url = js_queue.popleft()
            if js_url in js_visited:
                continue
            js_visited.add(js_url)
            try:
                response = self.fetcher.fetch(js_url)
            except ScanError as exc:
                result.errors.append(str(exc))
                continue
            result.js_files_analyzed += 1
            for endpoint in extract_endpoints(response.body, js_url, self.origin, js_url):
                _merge_endpoint(result.endpoints, endpoint)
            for reference in re.findall(r"(['\"])(?P<url>[^'\"]+\.js(?:\?[^'\"]*)?)\1", response.body):
                self._enqueue_js(reference.group("url"), js_url, js_queue, js_visited)
        return result

    def _form_endpoints(self, spec: PageSpec, page_url: str) -> list[Endpoint]:
        endpoints: list[Endpoint] = []
        for form in spec.forms:
            action = urljoin(page_url, form.action or page_url)
            try:
                action = ensure_same_origin(action, self.origin)
            except UnsafeTarget:
                continue
            parameters = []
            for parameter in form.inputs:
                parameter.location = "query" if form.method == "GET" else "form"
                parameter.sources = [page_url]
                parameters.append(parameter)
            _merge_endpoint(endpoints, Endpoint(form.method, action, parameters, [page_url]))
        if spec.hidden_inputs:
            hidden = [parameter for parameter in spec.hidden_inputs if parameter.name not in {p.name for f in spec.forms for p in f.inputs}]
            if hidden:
                for parameter in hidden:
                    parameter.sources = [page_url]
                _merge_endpoint(endpoints, Endpoint("GET", page_url, hidden, [page_url]))
        return endpoints

    def _enqueue_page(self, link: str, base: str, depth: int, queue: deque[tuple[str, int]], visited: set[str]) -> None:
        if depth >= self.max_depth:
            return
        absolute = urljoin(base, link)
        try:
            absolute = ensure_same_origin(absolute, self.origin)
        except UnsafeTarget:
            return
        if not is_static_asset(absolute) and absolute not in visited:
            queue.append((absolute, depth + 1))

    def _enqueue_js(self, reference: str, base: str, queue: deque[str], visited: set[str]) -> None:
        absolute = urljoin(base, reference)
        try:
            absolute = ensure_same_origin(absolute, self.origin)
        except UnsafeTarget:
            return
        if absolute not in visited:
            queue.append(absolute)

    def _discover_index_files(self, seed: str, queue: deque[tuple[str, int]], visited: set[str]) -> None:
        for path in ("/robots.txt", "/sitemap.xml"):
            url = urljoin(seed, path)
            try:
                response = self.fetcher.fetch(url)
            except ScanError:
                continue
            if response.status != 200:
                continue
            if path.endswith("robots.txt"):
                references = re.findall(r"^\s*(?:Disallow|Allow):\s*(\S+)", response.body, re.MULTILINE)
            else:
                references = re.findall(r"<loc>\s*([^<]+?)\s*</loc>", response.body)
            for reference in references:
                self._enqueue_page(reference, seed, 0, queue, visited)


DEFAULT_PAYLOADS = [
    "<script>window.__xss_killer_canary='__CANARY__'</script>",
    "<img src=x onerror=\"window.__xss_killer_canary='__CANARY__'\">",
    "<svg onload=\"window.__xss_killer_canary='__CANARY__'\"></svg>",
]


class ActiveScanner:
    def __init__(self, fetcher: SafeFetcher, browser_validator: object | None = None, scan_id: str = "local", max_requests: int = 100) -> None:
        self.fetcher = fetcher
        self.browser_validator = browser_validator
        self.scan_id = scan_id
        self.max_requests = max_requests

    def scan(self, endpoints: list[Endpoint], custom_payloads: list[str] | None = None) -> tuple[list[Finding], list[str]]:
        templates = list(DEFAULT_PAYLOADS)
        for payload in custom_payloads or []:
            if "__CANARY__" not in payload:
                raise ScanError("Every custom payload must contain the __CANARY__ placeholder")
            templates.append(payload)
        canary = f"xss-{uuid.uuid4().hex}"
        findings: list[Finding] = []
        errors: list[str] = []
        seen: set[tuple[str, str, str, str]] = set()
        starting_requests = self.fetcher.requests_made
        for endpoint in endpoints:
            if endpoint.method not in {"GET", "POST"}:
                continue
            for parameter in endpoint.parameters:
                if parameter.location == "header":
                    continue
                for template in templates:
                    if self.fetcher.requests_made - starting_requests >= self.max_requests:
                        return findings, errors
                    payload = template.replace("__CANARY__", canary)
                    request = self._build_request(endpoint, parameter, payload)
                    if request is None:
                        break
                    method, url, data, headers = request
                    try:
                        response = self.fetcher.fetch(url, method, data, headers)
                    except ScanError as exc:
                        errors.append(str(exc))
                        break
                    if "html" not in response.content_type.lower() and "xhtml" not in response.content_type.lower():
                        continue
                    exact = payload in response.body
                    canary_present = canary in response.body
                    if not exact and not (canary_present and self.browser_validator is not None):
                        continue
                    browser_confirmed = False
                    screenshot = None
                    if self.browser_validator is not None and canary_present:
                        try:
                            browser_result = self.browser_validator.validate(response.body, canary, self.scan_id)
                            browser_confirmed = browser_result.confirmed
                            screenshot = browser_result.screenshot_name
                            if browser_result.error:
                                errors.append(browser_result.error)
                        except Exception as exc:
                            errors.append(f"Browser validation failed: {exc}")
                    if not exact and not browser_confirmed:
                        continue
                    finding = Finding(
                        endpoint.method,
                        response.url,
                        parameter.name,
                        parameter.location,
                        payload,
                        self._evidence(response.body, payload, canary),
                        [
                            f"Send {method} to {url} with parameter {parameter.name} in {parameter.location}.",
                            f"Use payload: {payload}",
                            "Inspect the response and confirm that the payload is rendered as HTML rather than escaped text.",
                        ],
                        browser_confirmed=browser_confirmed,
                        screenshot=screenshot,
                    )
                    key = (finding.method, finding.url, finding.parameter, finding.location)
                    if key not in seen:
                        seen.add(key)
                        findings.append(finding)
                    break
        return findings, errors

    def _build_request(self, endpoint: Endpoint, parameter: Parameter, payload: str) -> tuple[str, str, bytes | None, dict[str, str]] | None:
        url = endpoint.url
        headers: dict[str, str] = {}
        if parameter.location == "query":
            parts = urlsplit(url)
            query = parse_qs(parts.query, keep_blank_values=True)
            query[parameter.name] = [payload]
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query, doseq=True), ""))
            return endpoint.method, url, None, headers
        if parameter.location == "path":
            if "{" + parameter.name + "}" in url:
                url = url.replace("{" + parameter.name + "}", quote(payload, safe=""))
            elif re.search(r":" + re.escape(parameter.name) + r"\b", urlsplit(url).path):
                url = re.sub(r":" + re.escape(parameter.name) + r"\b", quote(payload, safe=""), url)
            else:
                return None
            return endpoint.method, url, None, headers
        if parameter.location == "form":
            values = {
                item.name: item.value or ""
                for item in endpoint.parameters
                if item.location == "form"
            }
            values[parameter.name] = payload
            return "POST", url, urlencode(values).encode(), {"Content-Type": "application/x-www-form-urlencoded"}
        if parameter.location == "body":
            if endpoint.method != "POST":
                return None
            values = {
                item.name: item.value or ""
                for item in endpoint.parameters
                if item.location == "body"
            }
            values[parameter.name] = payload
            return "POST", url, json.dumps(values).encode(), {"Content-Type": "application/json"}
        return None

    def _evidence(self, body: str, payload: str, canary: str) -> str:
        index = body.find(canary)
        if index < 0:
            index = body.find(payload)
        if index < 0:
            return body[:500]
        start = max(0, index - 160)
        end = min(len(body), index + len(payload) + 160)
        return body[start:end]
