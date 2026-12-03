"""The discovery agent: expand targets, run the right scanners, collect results."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from .code_scan import scan_code
from .file_scan import scan_files
from .models import AssetResult
from .ssh_scan import scan_ssh
from .tls_scan import scan_tls

# Implicit-TLS ports worth checking during discovery (STARTTLS services are not probed)
DISCOVERY_TLS_PORTS = [443, 8443, 465, 993, 995, 636, 990, 5061, 6697, 9443]
DISCOVERY_SSH_PORTS = [22]
SCHEME_PORTS = {"https": 443, "tls": 443, "ldaps": 636, "imaps": 993, "pop3s": 995, "smtps": 465, "ssh": 22,
                "sftp": 22, "wss": 443}


@dataclass(frozen=True)
class Target:
    kind: str  # tls | ssh | host | path
    host: str = ""
    port: int = 0
    path: str = ""

    def __str__(self) -> str:
        if self.kind == "path":
            return self.path
        if self.kind == "host":
            return self.host
        return f"{self.kind}://{self.host}:{self.port}"


def parse_target(text: str) -> Target:
    t = text.strip()
    if not t:
        raise ValueError("empty target")
    if "://" in t:
        u = urlparse(t)
        scheme = u.scheme.lower()
        if scheme not in SCHEME_PORTS:
            raise ValueError(f"unsupported scheme {scheme!r} in {t!r}")
        kind = "ssh" if scheme in ("ssh", "sftp") else "tls"
        return Target(kind, u.hostname or "", u.port or SCHEME_PORTS[scheme])
    p = Path(t).expanduser()
    if t.startswith((".", "/", "~")) or p.exists():
        return Target("path", path=str(p))
    if t.startswith("[") and "]" in t:  # [ipv6]:port
        host, _, rest = t[1:].partition("]")
        port = int(rest.lstrip(":")) if rest.lstrip(":") else 0
        return Target("tls" if port else "host", host, port)
    if t.count(":") == 1:
        host, port = t.split(":")
        port_i = int(port)
        return Target("ssh" if port_i == 22 else "tls", host, port_i)
    return Target("host", t)


def port_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def expand(targets: list[Target], discover: bool, timeout: float, log: Callable[[str], None]) -> list[Target]:
    """Turn bare hosts into concrete endpoints."""
    out: list[Target] = []
    for t in targets:
        if t.kind != "host":
            out.append(t)
            continue
        if not discover:
            out.append(Target("tls", t.host, 443))
            continue
        log(f"Discovering TLS/SSH services on {t.host} ...")
        candidates = [("tls", p) for p in DISCOVERY_TLS_PORTS] + [("ssh", p) for p in DISCOVERY_SSH_PORTS]
        with ThreadPoolExecutor(max_workers=8) as ex:
            opened = list(ex.map(lambda c: (c, port_open(t.host, c[1], min(timeout, 2.0))), candidates))
        found = [Target(kind, t.host, port) for (kind, port), ok in opened if ok]
        log(f"  open: {', '.join(str(f.port) for f in found) or 'none'}")
        out.extend(found or [Target("tls", t.host, 443)])
    return out


def run(targets: list[Target], *, discover: bool = False, timeout: float = 8.0, workers: int = 8,
        log: Callable[[str], None] = lambda s: None) -> list[AssetResult]:
    concrete = expand(targets, discover, timeout, log)
    results: list[AssetResult] = []

    def net(t: Target) -> AssetResult:
        log(f"Scanning {t} ...")
        return scan_ssh(t.host, t.port, timeout) if t.kind == "ssh" else scan_tls(t.host, t.port, timeout=timeout)

    network = [t for t in concrete if t.kind in ("tls", "ssh")]
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        results.extend(ex.map(net, network))
    for t in concrete:
        if t.kind == "path":
            log(f"Scanning files and code under {t.path} ...")
            results.extend(scan_files(t.path))
            results.extend(scan_code(t.path))
    return results
