"""Turn findings into a readiness score and a prioritised migration plan."""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field

from .algorithms import QuantumStatus
from .models import AssetResult, Finding, Severity

WEIGHTS = {Severity.CRITICAL: 35, Severity.HIGH: 20, Severity.MEDIUM: 8, Severity.LOW: 2, Severity.INFO: 0}


def asset_score(r: AssetResult) -> int | None:
    if not r.ok:
        return None
    # Repeated identical issues in one asset should not count many times
    seen: set[tuple[str, str]] = set()
    penalty = 0
    for f in r.findings:
        key = (f.category, f.title)
        if key in seen:
            continue
        seen.add(key)
        penalty += WEIGHTS[f.severity]
    return max(0, 100 - penalty)


def level(score: int) -> str:
    if score >= 90:
        return "PQC-ready"
    if score >= 70:
        return "On track"
    if score >= 40:
        return "At risk"
    return "Not ready"


def grade(score: int) -> str:
    for cut, g in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if score >= cut:
            return g
    return "F"


@dataclass
class Action:
    priority: int
    title: str
    why: str
    assets: list[str] = field(default_factory=list)
    recommendation: str = ""


def _bucket(f: Finding) -> int | None:
    if f.severity == Severity.INFO:
        return None
    if f.category == "key-exchange" or (f.category == "encryption" and f.status == QuantumStatus.VULNERABLE):
        return 1  # harvest-now-decrypt-later exposure
    if f.status == QuantumStatus.BROKEN or f.severity == Severity.CRITICAL:
        return 1 if f.severity >= Severity.HIGH else 4
    if f.category in ("certificate", "signature") and f.severity >= Severity.HIGH:
        return 2  # long-lived trust anchors / weak keys
    if f.status == QuantumStatus.VULNERABLE:
        return 3
    return 4


PRIORITY_NAMES = {
    1: "Now: protect data in transit from harvest-now-decrypt-later",
    2: "Next: long-lived keys and certificates",
    3: "Plan: signatures and remaining classical public-key crypto",
    4: "Hygiene: classical weaknesses and symmetric strength",
}


def migration_plan(results: list[AssetResult]) -> list[Action]:
    actions: "OrderedDict[tuple[int, str], Action]" = OrderedDict()
    for r in results:
        for f in r.findings:
            b = _bucket(f)
            if b is None:
                continue
            key = (b, f.title if f.source != "code" else f"{f.algorithm} in code")
            a = actions.get(key)
            if a is None:
                a = actions[key] = Action(b, key[1], f.detail if f.source != "code" else "", recommendation=f.recommendation)
            where = f.location or f.asset
            if where not in a.assets:
                a.assets.append(where)
    return sorted(actions.values(), key=lambda a: (a.priority, -len(a.assets)))


@dataclass
class Summary:
    score: int
    grade: str
    level: str
    assets_scanned: int
    assets_failed: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    pq_key_exchange: list[str]
    no_pq_key_exchange: list[str]


def summarize(results: list[AssetResult]) -> Summary:
    # Network endpoints matter more than individual source files
    weighted = []
    for r in results:
        s = asset_score(r)
        if s is not None:
            weighted.extend([s] * (3 if r.source in ("tls", "ssh") else 1))
    score = round(sum(weighted) / len(weighted)) if weighted else 0
    sev = Counter(f.severity.label for r in results for f in r.findings)
    st = Counter(f.status.value for r in results for f in r.findings)
    pq, nopq = [], []
    for r in results:
        if r.source in ("tls", "ssh") and r.ok:
            kx = [f for f in r.findings if f.category == "key-exchange"]
            if any(f.severity == Severity.INFO for f in kx):
                pq.append(r.asset)
            else:
                nopq.append(r.asset)
    return Summary(score, grade(score), level(score), len(results), sum(1 for r in results if not r.ok),
                   {k.label: sev.get(k.label, 0) for k in sorted(Severity, reverse=True)}, dict(st), pq, nopq)
