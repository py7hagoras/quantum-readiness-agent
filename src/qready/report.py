"""Render results: terminal, JSON, Markdown, HTML and CycloneDX CBOM."""

from __future__ import annotations

import datetime as dt
import html
import json
import uuid
from typing import Any

from . import __version__
from .algorithms import QuantumStatus
from .models import AssetResult, Severity
from .scoring import PRIORITY_NAMES, Summary, asset_score, migration_plan

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "green"}
STATUS_ICON = {
    QuantumStatus.VULNERABLE: "✗", QuantumStatus.BROKEN: "✗", QuantumStatus.WEAKENED: "!",
    QuantumStatus.HYBRID: "✓", QuantumStatus.PQC: "✓", QuantumStatus.SAFE: "✓", QuantumStatus.UNKNOWN: "?",
}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ----------------------------------------------------------------------------- JSON
def to_json(results: list[AssetResult], summary: Summary) -> str:
    return json.dumps({
        "tool": "qready", "version": __version__, "generated": _now(),
        "summary": summary.__dict__,
        "migration_plan": [a.__dict__ for a in migration_plan(results)],
        "assets": [r.to_dict() | {"score": asset_score(r)} for r in results],
    }, indent=2, default=str)


# ----------------------------------------------------------------------------- Terminal
def print_terminal(results: list[AssetResult], summary: Summary, console=None, verbose: bool = False) -> None:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    con = console or Console()
    color = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "red"}[summary.grade]
    con.print(Panel.fit(
        f"[bold]Quantum readiness score: [{color}]{summary.score}/100 (grade {summary.grade})[/] — {summary.level}[/]\n"
        f"Assets scanned: {summary.assets_scanned}"
        + (f"   failed: {summary.assets_failed}" if summary.assets_failed else "")
        + "\nFindings: " + ", ".join(f"[{SEV_STYLE[k]}]{v} {k}[/]" for k, v in summary.by_severity.items() if v),
        title="qready", border_style=color))

    net = [r for r in results if r.source in ("tls", "ssh")]
    if net:
        t = Table(title="Network endpoints", show_lines=False, header_style="bold")
        for col in ("Endpoint", "Protocol", "Key exchange", "PQC?", "Cert / host key", "Score"):
            t.add_column(col)
        for r in net:
            if not r.ok:
                t.add_row(r.asset, "-", f"[red]error: {r.error}[/]", "-", "-", "-")
                continue
            kx = [f for f in r.findings if f.category == "key-exchange"]
            pq_ok = any(f.severity == Severity.INFO for f in kx)
            if r.source == "tls":
                proto = r.facts.get("tls_version", "?")
                group = r.facts.get("negotiated_group") or "?"
                leaf = next((c for c in r.facts.get("certificates", []) if c.get("role") == "leaf"), {})
                auth = leaf.get("public_key", "?")
            else:
                proto = (r.facts.get("banner") or "SSH").split("-", 2)[-1][:28]
                group = (r.facts.get("kex") or ["?"])[0]
                auth = ", ".join((r.facts.get("hostkey") or [])[:3])
            s = asset_score(r)
            t.add_row(r.asset, proto, group, "[green]yes[/]" if pq_ok else "[red]no[/]", auth, str(s))
        con.print(t)

    local = [r for r in results if r.source in ("file", "code")]
    if local:
        t = Table(title="Files and code", header_style="bold")
        t.add_column("Severity", no_wrap=True)
        t.add_column("Location", overflow="fold")
        t.add_column("What", overflow="fold")
        t.add_column("Quantum status", no_wrap=True)
        rows = sorted((f for r in local for f in r.findings), key=lambda f: -f.severity)
        shown = rows if verbose else rows[:40]
        for f in shown:
            what = f.algorithm if f.source == "code" and f.category != "dependency" else f.title
            t.add_row(f"[{SEV_STYLE[f.severity.label]}]{f.severity.label}[/]", f.location or f.asset, what,
                      f"{STATUS_ICON[f.status]} {f.status.value}")
        con.print(t)
        if len(rows) > len(shown):
            con.print(f"[dim]… {len(rows) - len(shown)} more (use --verbose or an output file)[/]")

    plan = migration_plan(results)
    if plan:
        con.print("\n[bold]Migration plan[/]")
        current = None
        for a in plan:
            if a.priority != current:
                current = a.priority
                con.print(f"\n[bold underline]{PRIORITY_NAMES[a.priority]}[/]")
            where = ", ".join(a.assets[:3]) + (f" (+{len(a.assets) - 3} more)" if len(a.assets) > 3 else "")
            con.print(f"  • [bold]{a.title}[/] — {where}")
            if a.recommendation:
                con.print(f"    [dim]→ {a.recommendation}[/]")
    for r in results:
        if not r.ok and r.source not in ("tls", "ssh"):
            con.print(f"[red]Could not scan {r.asset}: {r.error}[/]")


# ----------------------------------------------------------------------------- Markdown
def to_markdown(results: list[AssetResult], summary: Summary, ai_text: str = "") -> str:
    out = [f"# Quantum readiness report", "",
           f"Generated {_now()} by qready {__version__}.", "",
           f"**Score: {summary.score}/100 (grade {summary.grade}) — {summary.level}**", "",
           "| Severity | Count |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in summary.by_severity.items()]
    if ai_text:
        out += ["", "## AI analysis", "", ai_text]
    net = [r for r in results if r.source in ("tls", "ssh")]
    if net:
        out += ["", "## Network endpoints", "", "| Endpoint | Key exchange | PQC | Score | Notes |", "|---|---|---|---|---|"]
        for r in net:
            if not r.ok:
                out.append(f"| {r.asset} | error | - | - | {r.error} |")
                continue
            pq = any(f.category == "key-exchange" and f.severity == Severity.INFO for f in r.findings)
            kx = r.facts.get("negotiated_group") if r.source == "tls" else (r.facts.get("kex") or ["?"])[0]
            out.append(f"| {r.asset} | {kx} | {'yes' if pq else 'no'} | {asset_score(r)} | {r.facts.get('tls_version', r.facts.get('banner', ''))} |")
    out += ["", "## Migration plan"]
    current = None
    for a in migration_plan(results):
        if a.priority != current:
            current = a.priority
            out += ["", f"### {PRIORITY_NAMES[a.priority]}", ""]
        out.append(f"- **{a.title}** ({len(a.assets)} location(s): {', '.join(a.assets[:5])}{' …' if len(a.assets) > 5 else ''})")
        if a.recommendation:
            out.append(f"  - {a.recommendation}")
    out += ["", "## All findings", "", "| Severity | Asset | Algorithm | Status | Finding |", "|---|---|---|---|---|"]
    for r in results:
        for f in sorted(r.findings, key=lambda f: -f.severity):
            out.append(f"| {f.severity.label} | {f.location or f.asset} | {f.algorithm} | {f.status.value} | {f.title} |")
    return "\n".join(out) + "\n"


# ----------------------------------------------------------------------------- HTML
_CSS = """
:root{--bg:#f7f8fa;--card:#fff;--fg:#1b1f24;--muted:#5b6470;--line:#e3e6ea;--accent:#4f46e5;
--crit:#b42318;--high:#d92d20;--med:#b54708;--low:#0e7490;--info:#067647}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--fg:#e8eaed;--muted:#9aa3ae;--line:#2a2f39;
--accent:#818cf8;--crit:#f97066;--high:#f97066;--med:#fdb022;--low:#67e3f9;--info:#47cd89}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}h1{margin:0 0 4px;font-size:26px}h2{margin:32px 0 12px;font-size:19px}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 20px}
.hero{display:flex;gap:24px;align-items:center;flex-wrap:wrap;margin-top:16px}
.score{font-size:52px;font-weight:700;line-height:1}.grade{font-size:15px;color:var(--muted)}
.pills span{display:inline-block;margin:2px 6px 2px 0;padding:2px 10px;border-radius:999px;border:1px solid var(--line);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}.wrap{overflow-x:auto}
.sev{font-weight:600;text-transform:uppercase;font-size:12px}.critical{color:var(--crit)}.high{color:var(--high)}
.medium{color:var(--med)}.low{color:var(--low)}.info{color:var(--info)}.yes{color:var(--info);font-weight:600}.no{color:var(--high);font-weight:600}
ol.plan li{margin:6px 0}.rec{color:var(--muted);font-size:14px}code{font-size:13px}
.ai{white-space:pre-wrap}footer{margin-top:40px;font-size:13px;color:var(--muted)}
"""


def _e(s: Any) -> str:
    return html.escape(str(s))


def to_html(results: list[AssetResult], summary: Summary, ai_text: str = "") -> str:
    color = {"A": "var(--info)", "B": "var(--info)", "C": "var(--med)", "D": "var(--high)", "F": "var(--crit)"}[summary.grade]
    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>Quantum readiness report</title><style>{_CSS}</style></head><body><main>",
             "<h1>Quantum readiness report</h1>",
             f"<div class='muted'>Generated {_e(_now())} by qready {_e(__version__)}</div>",
             "<div class='card hero'>",
             f"<div><div class='score' style='color:{color}'>{summary.score}</div><div class='grade'>out of 100 · grade {summary.grade}</div></div>",
             f"<div><div style='font-size:20px;font-weight:600'>{_e(summary.level)}</div>"
             f"<div class='muted'>{summary.assets_scanned} assets scanned"
             + (f", {summary.assets_failed} failed" if summary.assets_failed else "") + "</div><div class='pills'>"
             + "".join(f"<span class='{k}'>{v} {k}</span>" for k, v in summary.by_severity.items() if v)
             + "</div></div></div>"]
    if ai_text:
        parts.append(f"<h2>AI analysis</h2><div class='card ai'>{_e(ai_text)}</div>")
    net = [r for r in results if r.source in ("tls", "ssh")]
    if net:
        parts.append("<h2>Network endpoints</h2><div class='card wrap'><table><tr><th>Endpoint</th><th>Protocol</th>"
                     "<th>Key exchange</th><th>Post-quantum</th><th>Certificate / host keys</th><th>Score</th></tr>")
        for r in net:
            if not r.ok:
                parts.append(f"<tr><td>{_e(r.asset)}</td><td colspan='5' class='high'>error: {_e(r.error)}</td></tr>")
                continue
            pq = any(f.category == "key-exchange" and f.severity == Severity.INFO for f in r.findings)
            if r.source == "tls":
                proto, kx = r.facts.get("tls_version", ""), r.facts.get("negotiated_group", "")
                auth = "<br>".join(f"{_e(c.get('role'))}: {_e(c.get('public_key'))} (until {_e(c.get('not_after'))})"
                                   for c in r.facts.get("certificates", []))
            else:
                proto, kx = r.facts.get("banner", ""), ", ".join((r.facts.get("kex") or [])[:3])
                auth = _e(", ".join(r.facts.get("hostkey") or []))
            parts.append(f"<tr><td>{_e(r.asset)}</td><td>{_e(proto)}</td><td><code>{_e(kx)}</code></td>"
                         f"<td class='{'yes' if pq else 'no'}'>{'yes' if pq else 'no'}</td><td>{auth}</td><td>{asset_score(r)}</td></tr>")
        parts.append("</table></div>")
    plan = migration_plan(results)
    if plan:
        parts.append("<h2>Migration plan</h2><div class='card'>")
        current = None
        for a in plan:
            if a.priority != current:
                if current is not None:
                    parts.append("</ol>")
                current = a.priority
                parts.append(f"<h3>{_e(PRIORITY_NAMES[a.priority])}</h3><ol class='plan'>")
            where = ", ".join(a.assets[:5]) + (f" and {len(a.assets) - 5} more" if len(a.assets) > 5 else "")
            parts.append(f"<li><strong>{_e(a.title)}</strong> <span class='muted'>— {_e(where)}</span>"
                         + (f"<div class='rec'>{_e(a.recommendation)}</div>" if a.recommendation else "") + "</li>")
        parts.append("</ol></div>")
    parts.append("<h2>All findings</h2><div class='card wrap'><table><tr><th>Severity</th><th>Where</th><th>Algorithm</th>"
                 "<th>Quantum status</th><th>Finding</th></tr>")
    for f in sorted((f for r in results for f in r.findings), key=lambda f: -f.severity):
        parts.append(f"<tr><td class='sev {f.severity.label}'>{f.severity.label}</td><td>{_e(f.location or f.asset)}</td>"
                     f"<td>{_e(f.algorithm)}</td><td>{_e(f.status.value)}</td><td>{_e(f.title)}"
                     + (f"<div class='rec'>{_e(f.detail)}</div>" if f.detail else "") + "</td></tr>")
    parts.append("</table></div><footer>Quantum-vulnerable = broken by Shor's algorithm (RSA, DH, ECC). "
                 "Hybrid PQC = classical + ML-KEM combined. Scores are a prioritisation aid, not a certification.</footer>"
                 "</main></body></html>")
    return "".join(parts)


# ----------------------------------------------------------------------------- CycloneDX CBOM
_PRIMITIVE = {"key-exchange": "key-agree", "signature": "signature", "certificate": "signature",
              "encryption": "block-cipher", "hash": "hash", "pqc": "kem", "protocol": "other", "dependency": "other"}


def to_cbom(results: list[AssetResult]) -> str:
    """A CycloneDX 1.6 Cryptography Bill of Materials (one component per distinct algorithm)."""
    comps: dict[str, dict] = {}
    for r in results:
        for f in r.findings:
            if f.category in ("protocol", "dependency"):
                continue
            key = f.algorithm
            c = comps.get(key)
            if c is None:
                c = comps[key] = {
                    "type": "cryptographic-asset", "bom-ref": f"crypto-{len(comps) + 1}", "name": f.algorithm,
                    "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                        "primitive": _PRIMITIVE.get(f.category, "other"),
                        "nistQuantumSecurityLevel": 0 if f.status in (QuantumStatus.VULNERABLE, QuantumStatus.BROKEN) else
                        (1 if f.status == QuantumStatus.WEAKENED else 3)}},
                    "properties": [{"name": "qready:quantum-status", "value": f.status.value}],
                    "evidence": {"occurrences": []}}
            loc = f.location or f.asset
            if {"location": loc} not in c["evidence"]["occurrences"]:
                c["evidence"]["occurrences"].append({"location": loc})
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                     "tools": {"components": [{"type": "application", "name": "qready", "version": __version__}]}},
        "components": list(comps.values())}, indent=2)
