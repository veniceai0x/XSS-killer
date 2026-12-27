from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Parameter:
    name: str
    location: str
    value: str | None = None
    hidden: bool = False
    sources: list[str] = field(default_factory=list)


@dataclass
class Endpoint:
    method: str
    url: str
    parameters: list[Parameter] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


@dataclass
class Finding:
    method: str
    url: str
    parameter: str
    location: str
    payload: str
    evidence: str
    steps: list[str]
    browser_confirmed: bool = False
    screenshot: str | None = None


@dataclass
class ScanReport:
    id: str
    target: str
    mode: str
    status: str
    created_at: str
    completed_at: str | None = None
    pages_crawled: int = 0
    js_files_analyzed: int = 0
    endpoints: list[Endpoint] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    requests_made: int = 0

    def to_dict(self) -> dict:
        data = asdict(self)
        data["summary"] = {
            "pages_crawled": self.pages_crawled,
            "js_files_analyzed": self.js_files_analyzed,
            "endpoints": len(self.endpoints),
            "parameters": sum(len(endpoint.parameters) for endpoint in self.endpoints),
            "findings": len(self.findings),
            "requests_made": self.requests_made,
        }
        return data
