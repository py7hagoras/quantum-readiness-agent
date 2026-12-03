"""A tiny, read-only TLS ClientHello prober.

Python's ``ssl`` module cannot tell us which key-exchange *group* a server
picked, and most OpenSSL builds cannot offer ML-KEM yet. So we speak just enough
TLS by hand: send one ClientHello, read the ServerHello (or HelloRetryRequest /
alert) and hang up. That is exactly what any browser does at the start of a
connection, so it is non-intrusive.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec, x25519

try:  # cryptography >= 46 ships ML-KEM
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem
except Exception:  # pragma: no cover - older cryptography
    _mlkem = None

from cryptography.hazmat.primitives import serialization

X25519 = 0x001D
SECP256R1 = 0x0017
SECP384R1 = 0x0018
X25519MLKEM768 = 0x11EC
SECP256R1MLKEM768 = 0x11EB
SECP384R1MLKEM1024 = 0x11ED
MLKEM768 = 0x0201
MLKEM1024 = 0x0202
X25519KYBER768_DRAFT = 0x6399

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

TLS_VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}

CIPHER_SUITES = [
    0x1301, 0x1302, 0x1303,  # TLS 1.3
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,  # ECDHE (TLS 1.2)
    0x009E, 0x009F,  # DHE-RSA-AES-GCM
    0x009C, 0x009D,  # RSA key transport (no forward secrecy)
]

SIG_ALGS = [
    0x0904, 0x0905, 0x0906,  # ML-DSA-44/65/87 (draft codepoints)
    0x0403, 0x0503, 0x0603,  # ecdsa_secp*_sha*
    0x0807, 0x0808,  # ed25519, ed448
    0x0804, 0x0805, 0x0806,  # rsa_pss_rsae
    0x0809, 0x080A, 0x080B,  # rsa_pss_pss
    0x0401, 0x0501, 0x0601,  # rsa_pkcs1
]

ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version", 71: "insufficient_security",
          80: "internal_error", 109: "missing_extension", 112: "unrecognized_name"}


def _mlkem_public(level: int = 768) -> bytes:
    """A real ML-KEM encapsulation key (or a well-formed random one)."""
    if _mlkem is not None:
        cls = _mlkem.MLKEM768PrivateKey if level == 768 else _mlkem.MLKEM1024PrivateKey
        return cls.generate().public_key().public_bytes_raw()
    # Fallback: k*256 coefficients < q=3329 packed 12 bits each, plus 32-byte rho.
    k = 3 if level == 768 else 4
    out = bytearray()
    coeffs = [int.from_bytes(os.urandom(2), "big") % 3329 for _ in range(k * 256)]
    for i in range(0, len(coeffs), 2):
        a, b = coeffs[i], coeffs[i + 1]
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out) + os.urandom(32)


def _x25519_public() -> bytes:
    return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()


def _ec_public(curve: ec.EllipticCurve) -> bytes:
    return ec.generate_private_key(curve).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def key_share_for(group: int) -> bytes:
    if group == X25519:
        return _x25519_public()
    if group == SECP256R1:
        return _ec_public(ec.SECP256R1())
    if group == SECP384R1:
        return _ec_public(ec.SECP384R1())
    if group == X25519MLKEM768:  # ML-KEM first, then X25519 (draft-ietf-tls-ecdhe-mlkem)
        return _mlkem_public(768) + _x25519_public()
    if group == SECP256R1MLKEM768:  # ECDH first for the NIST-curve hybrids
        return _ec_public(ec.SECP256R1()) + _mlkem_public(768)
    if group == SECP384R1MLKEM1024:
        return _ec_public(ec.SECP384R1()) + _mlkem_public(1024)
    if group == MLKEM768:
        return _mlkem_public(768)
    if group == MLKEM1024:
        return _mlkem_public(1024)
    raise ValueError(f"no key share generator for group 0x{group:04x}")


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _vec16(items: list[int]) -> bytes:
    raw = b"".join(struct.pack("!H", i) for i in items)
    return struct.pack("!H", len(raw)) + raw


def build_client_hello(server_name: str | None, groups: list[int], key_share_groups: list[int],
                       tls12: bool = True) -> bytes:
    exts = b""
    if server_name and not _is_ip(server_name):
        name = server_name.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    versions = [0x0304] + ([0x0303] if tls12 else [])
    vraw = b"".join(struct.pack("!H", v) for v in versions)
    exts += _ext(0x002B, bytes([len(vraw)]) + vraw)  # supported_versions
    exts += _ext(0x000A, _vec16(groups))  # supported_groups
    exts += _ext(0x000B, b"\x01\x00")  # ec_point_formats: uncompressed
    exts += _ext(0x000D, _vec16(SIG_ALGS))  # signature_algorithms
    shares = b""
    for g in key_share_groups:
        ks = key_share_for(g)
        shares += struct.pack("!HH", g, len(ks)) + ks
    exts += _ext(0x0033, struct.pack("!H", len(shares)) + shares)  # key_share
    exts += _ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes: psk_dhe_ke
    exts += _ext(0xFF01, b"\x00")  # renegotiation_info

    body = struct.pack("!H", 0x0303) + os.urandom(32)
    body += b"\x20" + os.urandom(32)  # legacy session id (middlebox compat)
    suites = b"".join(struct.pack("!H", c) for c in CIPHER_SUITES)
    body += struct.pack("!H", len(suites)) + suites
    body += b"\x01\x00"  # compression: null
    body += struct.pack("!H", len(exts)) + exts

    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


@dataclass
class ProbeResult:
    outcome: str  # server_hello | hello_retry | alert | no_tls | error
    version: str = ""
    selected_group: int | None = None
    cipher_suite: int | None = None
    alert: str = ""
    error: str = ""
    tls12_curve: int | None = None  # group from a TLS 1.2 ServerKeyExchange
    tls12_kex: str = ""  # ECDHE | DHE | RSA
    certificates: list[bytes] = field(default_factory=list)  # DER, TLS 1.2 only (1.3 encrypts them)


class _Reader:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""

    def _need(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("connection closed by server")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def record(self) -> tuple[int, bytes]:
        hdr = self._need(5)
        ctype, _ver, length = struct.unpack("!BHH", hdr)
        if ctype not in (20, 21, 22, 23) or length > 18432:
            raise ValueError("not a TLS record")
        return ctype, self._need(length)


def parse_server_hello(body: bytes) -> ProbeResult:
    """Parse a ServerHello handshake body (after the 4-byte handshake header)."""
    legacy_version = struct.unpack("!H", body[0:2])[0]
    random = body[2:34]
    sid_len = body[34]
    p = 35 + sid_len
    cipher = struct.unpack("!H", body[p:p + 2])[0]
    p += 3  # cipher + compression
    res = ProbeResult(outcome="hello_retry" if random == HRR_RANDOM else "server_hello", cipher_suite=cipher)
    version = legacy_version
    if p + 2 <= len(body):
        ext_total = struct.unpack("!H", body[p:p + 2])[0]
        p += 2
        end = p + ext_total
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", body[p:p + 4])
            data = body[p + 4:p + 4 + elen]
            if etype == 0x002B and elen >= 2:
                version = struct.unpack("!H", data[:2])[0]
            elif etype == 0x0033 and elen >= 2:
                res.selected_group = struct.unpack("!H", data[:2])[0]
            p += 4 + elen
    res.version = TLS_VERSIONS.get(version, f"0x{version:04x}")
    return res


def _parse_tls12_flight(res: ProbeResult, messages: list[tuple[int, bytes]]) -> None:
    """Pull certificates and the key-exchange group out of a cleartext TLS 1.2 flight."""
    for mtype, body in messages:
        if mtype == 11:  # Certificate
            total = int.from_bytes(body[0:3], "big")
            p = 3
            while p < 3 + total:
                clen = int.from_bytes(body[p:p + 3], "big")
                res.certificates.append(body[p + 3:p + 3 + clen])
                p += 3 + clen
        elif mtype == 12:  # ServerKeyExchange
            if body and body[0] == 3:  # named_curve
                res.tls12_kex = "ECDHE"
                res.tls12_curve = struct.unpack("!H", body[1:3])[0]
            else:
                res.tls12_kex = "DHE"
    if not res.tls12_kex and res.certificates:
        res.tls12_kex = "RSA"  # no ServerKeyExchange -> static RSA key transport


def probe(host: str, port: int, groups: list[int], key_share_groups: list[int],
          server_name: str | None = None, timeout: float = 8.0) -> ProbeResult:
    """Send one ClientHello and report how the server answered."""
    hello = build_client_hello(server_name or host, groups, key_share_groups)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            rd = _Reader(sock)
            hs_buf = b""
            res: ProbeResult | None = None
            flight: list[tuple[int, bytes]] = []
            while True:
                try:
                    ctype, data = rd.record()
                except ConnectionError:
                    if res is not None:
                        return res
                    raise
                if ctype == 21:  # alert
                    desc = data[1] if len(data) > 1 else -1
                    if res is not None:
                        return res
                    return ProbeResult(outcome="alert", alert=ALERTS.get(desc, f"alert {desc}"))
                if ctype != 22:
                    if res is not None:
                        return res
                    return ProbeResult(outcome="error", error=f"unexpected record type {ctype}")
                hs_buf += data
                while len(hs_buf) >= 4:
                    mlen = int.from_bytes(hs_buf[1:4], "big")
                    if len(hs_buf) < 4 + mlen:
                        break
                    mtype, mbody = hs_buf[0], hs_buf[4:4 + mlen]
                    hs_buf = hs_buf[4 + mlen:]
                    if res is None:
                        if mtype != 2:
                            return ProbeResult(outcome="error", error=f"expected ServerHello, got {mtype}")
                        res = parse_server_hello(mbody)
                        if res.version == "TLS 1.3" or res.outcome == "hello_retry":
                            return res  # everything after this is encrypted
                    else:
                        flight.append((mtype, mbody))
                        if mtype == 14:  # ServerHelloDone
                            _parse_tls12_flight(res, flight)
                            return res
    except (ValueError, IndexError, struct.error) as exc:
        return ProbeResult(outcome="no_tls", error=f"not a TLS service ({exc})")
    except (OSError, ConnectionError) as exc:
        return ProbeResult(outcome="error", error=str(exc) or exc.__class__.__name__)
