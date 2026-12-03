"""Read an SSH server's advertised algorithms (banner + KEXINIT only, no login)."""

from __future__ import annotations

import socket
import struct

from .algorithms import QuantumStatus, ssh_hostkey_status, ssh_kex_status
from .models import AssetResult, Finding, Severity

CLIENT_BANNER = b"SSH-2.0-qready_0.1\r\n"
NAME_LISTS = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c"]


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if not payload or payload[0] != 20:
        raise ValueError("not an SSH_MSG_KEXINIT")
    p = 17  # msg type + 16-byte cookie
    out: dict[str, list[str]] = {}
    for name in NAME_LISTS:
        (n,) = struct.unpack("!I", payload[p:p + 4])
        raw = payload[p + 4:p + 4 + n].decode("ascii", "replace")
        out[name] = [x for x in raw.split(",") if x]
        p += 4 + n
    return out


def read_server_kexinit(host: str, port: int, timeout: float = 8.0) -> tuple[str, dict[str, list[str]]]:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(CLIENT_BANNER)
        buf = b""
        banner = ""
        while not banner:
            chunk = s.recv(4096)
            if not chunk:
                raise ConnectionError("connection closed before SSH banner")
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.rstrip(b"\r").decode("utf-8", "replace")
                if text.startswith("SSH-"):
                    banner = text
                    break
            if len(buf) > 65536:
                raise ValueError("no SSH banner")

        def need(n: int) -> bytes:
            nonlocal buf
            while len(buf) < n:
                chunk = s.recv(65536)
                if not chunk:
                    raise ConnectionError("connection closed during KEXINIT")
                buf += chunk
            out, buf = buf[:n], buf[n:]
            return out

        (plen,) = struct.unpack("!I", need(4))
        if plen > 35000:
            raise ValueError("implausible SSH packet length")
        packet = need(plen)
        pad = packet[0]
        payload = packet[1:plen - pad]
        return banner, parse_kexinit(payload)


def analyze_ssh(asset: str, banner: str, algs: dict[str, list[str]]) -> AssetResult:
    res = AssetResult(asset=asset, source="ssh")
    res.facts = {"banner": banner, **{k: v for k, v in algs.items() if k in ("kex", "hostkey", "enc_s2c")}}
    kex = [k for k in algs.get("kex", []) if ssh_kex_status(k) != QuantumStatus.UNKNOWN]
    pq = [k for k in kex if ssh_kex_status(k) == QuantumStatus.HYBRID]
    if pq:
        # OpenSSH picks the first client algorithm the server also supports, so support is what matters,
        # but note the server's own ordering too.
        first = kex[0] if kex else ""
        res.findings.append(Finding(asset, "ssh", "key-exchange", ", ".join(pq), QuantumStatus.HYBRID, Severity.INFO,
                                    f"Post-quantum SSH key exchange available ({pq[0]})",
                                    detail="Clients that support it (OpenSSH 9.0+ for sntrup761, 9.9+ for ML-KEM) get "
                                           "hybrid post-quantum session keys."
                                           + ("" if first in pq else f" Server's first preference is still {first}.")))
        if not any("mlkem" in k for k in pq):
            res.findings.append(Finding(asset, "ssh", "key-exchange", pq[0], QuantumStatus.HYBRID, Severity.LOW,
                                        "Only sntrup761 hybrid offered, not the NIST ML-KEM hybrid",
                                        recommendation="Upgrade to OpenSSH 9.9+ and enable mlkem768x25519-sha256 "
                                                       "(the default from OpenSSH 10.0)."))
    else:
        res.findings.append(Finding(asset, "ssh", "key-exchange", kex[0] if kex else "unknown", QuantumStatus.VULNERABLE,
                                    Severity.HIGH, "No post-quantum SSH key exchange",
                                    detail="Every offered key exchange is broken by Shor's algorithm, so recorded "
                                           "sessions (including anything typed or copied over them) could be decrypted later.",
                                    recommendation="Upgrade to OpenSSH 9.9+ and put mlkem768x25519-sha256 and "
                                                   "sntrup761x25519-sha512@openssh.com first in KexAlgorithms."))
    hk = algs.get("hostkey", [])
    vuln = [h for h in hk if ssh_hostkey_status(h) == QuantumStatus.VULNERABLE]
    if hk and len(vuln) == len(hk):
        res.findings.append(Finding(asset, "ssh", "signature", ", ".join(hk), QuantumStatus.VULNERABLE, Severity.MEDIUM,
                                    "SSH host keys are quantum-vulnerable",
                                    detail="Host key signatures only matter at connection time (no harvest-now risk), but "
                                           "a future quantum attacker could impersonate this server.",
                                    recommendation="Track OpenSSH's post-quantum signature support and keep host-key "
                                                   "rotation automated."))
    if "ssh-rsa" in hk or "ssh-dss" in hk:
        res.findings.append(Finding(asset, "ssh", "signature", "ssh-rsa/ssh-dss (SHA-1)", QuantumStatus.BROKEN,
                                    Severity.MEDIUM, "Legacy SHA-1 host key signatures offered",
                                    recommendation="Disable ssh-rsa and ssh-dss; keep rsa-sha2-256/512 or ed25519."))
    return res


def scan_ssh(host: str, port: int = 22, timeout: float = 8.0) -> AssetResult:
    asset = f"ssh://{host}:{port}"
    try:
        banner, algs = read_server_kexinit(host, port, timeout)
    except (OSError, ValueError, ConnectionError, struct.error) as exc:
        return AssetResult(asset=asset, source="ssh", ok=False, error=str(exc) or exc.__class__.__name__)
    return analyze_ssh(asset, banner, algs)
