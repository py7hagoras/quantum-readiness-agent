"""Core data structures shared by every scanner and reporter."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any

from .algorithms import QuantumStatus


class Severity(IntEnum):
    INFO = 0  # good news / informational
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass
class Finding:
    """One cryptographic observation on one asset."""

    asset: str  # e.g. "tls://example.com:443", "file:certs/server.pem"
    source: str  # scanner name: tls | ssh | file | code
    category: str  # key-exchange | signature | certificate | encryption | hash | pqc
    algorithm: str
    status: QuantumStatus
    severity: Severity
    title: str
    detail: str = ""
    recommendation: str = ""
    location: str = ""  # file:line for code findings
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["severity"] = self.severity.label
        return d


@dataclass
class AssetResult:
    """Everything one scanner learned about one asset."""

    asset: str
    source: str
    ok: bool = True
    error: str = ""
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)  # raw observations

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset": self.asset,
            "source": self.source,
            "ok": self.ok,
            "error": self.error,
            "facts": self.facts,
            "findings": [f.to_dict() for f in self.findings],
        }
