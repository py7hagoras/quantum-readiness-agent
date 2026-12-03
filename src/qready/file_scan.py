"""Inventory certificates and keys stored on disk. Key material is never printed."""

from __future__ import annotations

import base64
import os
import re
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .algorithms import QuantumStatus, public_key_status
from .certs import analyze_certificate, describe_public_key
from .models import AssetResult, Finding, Severity

CERT_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".csr", ".p8", ".ca-bundle"}
SSH_NAMES = {"authorized_keys", "known_hosts", "id_rsa.pub", "id_ecdsa.pub", "id_ed25519.pub",
             "ssh_host_rsa_key.pub", "ssh_host_ecdsa_key.pub", "ssh_host_ed25519_key.pub"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".mypy_cache"}
MAX_BYTES = 2_000_000

PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
SSH_PUB_RE = re.compile(r"(?:^|\s)((?:ssh|ecdsa-sha2|sk-)[a-z0-9@.\-]*)\s+(AAAA[0-9A-Za-z+/=]+)")


def _ssh_key_desc(alg: str, blob_b64: str) -> str:
    if alg == "ssh-rsa":
        try:
            blob = base64.b64decode(blob_b64)
            p = 0
            for _ in range(2):  # skip alg name, exponent
                (n,) = struct.unpack("!I", blob[p:p + 4])
                p += 4 + n
            (n,) = struct.unpack("!I", blob[p:p + 4])
            mod = blob[p + 4:p + 4 + n].lstrip(b"\x00")
            return f"RSA-{len(mod) * 8}"
        except Exception:
            return "RSA"
    if alg.startswith("ecdsa-sha2-"):
        return "EC-" + alg.removeprefix("ecdsa-sha2-")
    if "ed25519" in alg:
        return "Ed25519"
    if alg == "ssh-dss":
        return "DSA-1024"
    return alg


def _key_finding(asset: str, desc: str, what: str, location: str) -> Finding | None:
    st = public_key_status(desc)
    if st == QuantumStatus.PQC:
        return Finding(asset, "file", "pqc", desc, st, Severity.INFO, f"Post-quantum {what} ({desc})", location=location)
    if st != QuantumStatus.VULNERABLE:
        return None
    sev = Severity.MEDIUM
    detail = f"{desc} is broken by Shor's algorithm."
    if desc.startswith("RSA-") and desc[4:].isdigit() and int(desc[4:]) < 2048:
        sev, detail = Severity.HIGH, detail + " It is also below 2048 bits (weak today)."
    if desc.startswith("DSA"):
        sev, detail = Severity.HIGH, detail + " DSA is also deprecated classically."
    return Finding(asset, "file", "signature" if what != "key-agreement key" else "key-exchange", desc, st, sev,
                   f"Quantum-vulnerable {what} ({desc})", detail=detail,
                   recommendation="Inventory where this key is used and plan its replacement with ML-DSA / ML-KEM "
                                  "(or hybrids) as your software stack adds support.",
                   location=location)


def scan_file(path: Path, root: Path) -> AssetResult | None:
    rel = str(path.relative_to(root)) if path != root else path.name
    asset = f"file:{rel}"
    try:
        data = path.read_bytes()[:MAX_BYTES]
    except OSError as exc:
        return AssetResult(asset=asset, source="file", ok=False, error=str(exc))
    res = AssetResult(asset=asset, source="file")
    items: list[dict] = []

    def add_cert(cert: x509.Certificate, idx: int) -> None:
        role = "root" if cert.subject == cert.issuer else "certificate"
        facts, findings = analyze_certificate(cert, asset, "file", role, location=f"{rel}#{idx}")
        items.append({"type": "certificate", **facts})
        res.findings.extend(findings)

    blocks = PEM_RE.findall(data)
    for i, m in enumerate(PEM_RE.finditer(data)):
        kind = m.group(1).decode()
        pem = m.group(0)
        loc = f"{rel}#{i}"
        try:
            if kind in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                add_cert(x509.load_pem_x509_certificate(pem.replace(b"TRUSTED ", b"").replace(b"X509 ", b"")), i)
            elif kind in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                csr = x509.load_pem_x509_csr(pem.replace(b"NEW ", b""))
                desc = describe_public_key(csr.public_key())
                items.append({"type": "csr", "public_key": desc})
                if f := _key_finding(asset, desc, "certificate request", loc):
                    res.findings.append(f)
            elif kind.endswith("PUBLIC KEY"):
                desc = describe_public_key(serialization.load_pem_public_key(pem))
                items.append({"type": "public-key", "public_key": desc})
                if f := _key_finding(asset, desc, "public key", loc):
                    res.findings.append(f)
            elif kind.endswith("PRIVATE KEY"):
                if kind == "ENCRYPTED PRIVATE KEY" or b"ENCRYPTED" in pem[:200]:
                    items.append({"type": "private-key", "public_key": "encrypted (algorithm hidden)"})
                    continue
                if kind == "OPENSSH PRIVATE KEY":
                    key = serialization.load_ssh_private_key(pem, password=None)
                else:
                    key = serialization.load_pem_private_key(pem, password=None)
                desc = describe_public_key(key.public_key())
                what = "key-agreement key" if desc in ("X25519", "X448") or desc.startswith("DH") else "private key"
                items.append({"type": "private-key", "public_key": desc})
                if f := _key_finding(asset, desc, what, loc):
                    res.findings.append(f)
            elif kind == "DH PARAMETERS":
                params = serialization.load_pem_parameters(pem)
                desc = f"DH-{params.parameter_numbers().p.bit_length()}"
                items.append({"type": "dh-params", "public_key": desc})
                if f := _key_finding(asset, desc, "key-agreement key", loc):
                    res.findings.append(f)
        except (TypeError, ValueError) as exc:
            if "password" in str(exc).lower() or "encrypted" in str(exc).lower():
                items.append({"type": "private-key", "public_key": "encrypted (algorithm hidden)"})
            else:
                items.append({"type": kind.lower(), "error": f"could not parse: {exc}"})
        except Exception as exc:  # unsupported algorithm etc.
            items.append({"type": kind.lower(), "error": f"could not parse: {exc}"})

    if not blocks and path.suffix.lower() in (".der", ".cer", ".crt"):
        try:
            add_cert(x509.load_der_x509_certificate(data), 0)
        except Exception:
            pass

    if not blocks:
        text = data.decode("utf-8", "replace")
        for n, line in enumerate(text.splitlines(), 1):
            m = SSH_PUB_RE.search(line)
            if not m:
                continue
            desc = _ssh_key_desc(m.group(1), m.group(2))
            items.append({"type": "ssh-public-key", "public_key": desc, "line": n})
            if f := _key_finding(asset, desc, "SSH key", f"{rel}:{n}"):
                res.findings.append(f)

    if not items:
        return None
    res.facts["items"] = items
    return res


def iter_candidate_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in CERT_EXT or fn in SSH_NAMES or fn.startswith("id_") or fn.endswith((".pem", ".crt")):
                yield p


def scan_files(root: str | Path) -> list[AssetResult]:
    root = Path(root)
    base = root.parent if root.is_file() else root
    out = []
    for p in iter_candidate_files(root):
        r = scan_file(p, base)
        if r is not None:
            out.append(r)
    return out
