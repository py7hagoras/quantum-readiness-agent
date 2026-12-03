"""Command line interface: ``qready scan TARGET...``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .agent import parse_target, run
from .report import print_terminal, to_cbom, to_html, to_json, to_markdown
from .scoring import summarize

EPILOG = """examples:
  qready scan example.com                     TLS on port 443
  qready scan example.com --discover          find TLS/SSH services on common ports first
  qready scan ssh://git.example.com           SSH key exchange and host keys
  qready scan mail.example.com:993 ./my-app   an IMAPS endpoint plus a source tree
  qready scan -f targets.txt --html report.html --cbom cbom.json
  qready scan ./infra --ai --md report.md     add a Claude-written migration roadmap

Only scan systems you own or are authorised to assess. qready performs ordinary
handshakes (like a browser or ssh client would) and never logs in or exploits anything."""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="qready", description="Quantum readiness checker and cryptographic discovery agent.",
                                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"qready {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan hosts, URLs, files and source code",
                       epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("targets", nargs="*", help="host, host:port, https://, ssh://, tls:// URL, or a local path")
    s.add_argument("-f", "--targets-file", type=Path, help="file with one target per line (# for comments)")
    s.add_argument("--discover", action="store_true", help="probe common TLS/SSH ports on bare hostnames")
    s.add_argument("--timeout", type=float, default=8.0, help="network timeout in seconds (default 8)")
    s.add_argument("--workers", type=int, default=8, help="parallel network scans (default 8)")
    s.add_argument("--json", type=Path, metavar="FILE", help="write the full results as JSON")
    s.add_argument("--html", type=Path, metavar="FILE", help="write a self-contained HTML report")
    s.add_argument("--md", type=Path, metavar="FILE", help="write a Markdown report")
    s.add_argument("--cbom", type=Path, metavar="FILE", help="write a CycloneDX 1.6 cryptography bill of materials")
    s.add_argument("--ai", action="store_true", help="ask Claude for an executive summary and migration roadmap")
    s.add_argument("--ai-model", default=None, help="Claude model for --ai (default claude-opus-5-5 or $QREADY_MODEL)")
    s.add_argument("--fail-under", type=int, metavar="SCORE", help="exit with status 2 if the score is below SCORE (for CI)")
    s.add_argument("-q", "--quiet", action="store_true", help="no terminal report")
    s.add_argument("-v", "--verbose", action="store_true", help="show every file/code finding")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from rich.console import Console

    con = Console(stderr=False)
    err = Console(stderr=True)
    raw = list(args.targets)
    if args.targets_file:
        raw += [ln.split("#", 1)[0].strip() for ln in args.targets_file.read_text().splitlines()]
    raw = [t for t in raw if t]
    if not raw:
        err.print("[red]No targets given.[/] Try: qready scan example.com   (see qready scan --help)")
        return 1
    try:
        targets = [parse_target(t) for t in raw]
    except ValueError as exc:
        err.print(f"[red]{exc}[/]")
        return 1

    log = (lambda s: None) if args.quiet else (lambda s: err.print(f"[dim]{s}[/]"))
    results = run(targets, discover=args.discover, timeout=args.timeout, workers=args.workers, log=log)
    summary = summarize(results)

    ai_text = ""
    if args.ai:
        log("Asking Claude for an executive summary and migration roadmap ...")
        try:
            from .ai import DEFAULT_MODEL, ai_report
            ai_text = ai_report(results, summary, args.ai_model or DEFAULT_MODEL)
        except Exception as exc:
            err.print(f"[yellow]AI report skipped: {exc}[/]")

    if not args.quiet:
        print_terminal(results, summary, con, verbose=args.verbose)
        if ai_text:
            from rich.markdown import Markdown
            con.rule("AI analysis")
            con.print(Markdown(ai_text))
    outputs = {args.json: lambda: to_json(results, summary), args.html: lambda: to_html(results, summary, ai_text),
               args.md: lambda: to_markdown(results, summary, ai_text), args.cbom: lambda: to_cbom(results)}
    for path, render in outputs.items():
        if path:
            path.write_text(render(), encoding="utf-8")
            log(f"Wrote {path}")
    if args.fail_under is not None and summary.score < args.fail_under:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
