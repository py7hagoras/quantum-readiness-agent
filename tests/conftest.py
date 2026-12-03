"""Local test servers, so the suite needs no internet access."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import struct
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def make_cert(tmp: Path, key_type: str = "rsa", years: int = 1, name: str = "localhost") -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if key_type == "rsa" \
        else ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=365 * years))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(key, hashes.SHA256()))
    cp, kp = tmp / f"{name}-{key_type}.crt", tmp / f"{name}-{key_type}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return cp, kp


class _Server:
    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._safe, args=(conn,), daemon=True).start()

    def _safe(self, conn):
        try:
            self.handler(conn)
        except Exception:
            pass
        finally:
            conn.close()

    def close(self):
        self.stop = True
        self.sock.close()


def _tls_server(tmp: Path, max_version=None, key_type="rsa", ciphers=None, curve=None):
    cp, kp = make_cert(tmp, key_type)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    if max_version:
        ctx.maximum_version = max_version
    if ciphers:
        ctx.set_ciphers(ciphers)
    if curve:
        ctx.set_ecdh_curve(curve)  # restricts the server to one classical group

    def handle(conn):
        with ctx.wrap_socket(conn, server_side=True) as s:
            try:
                s.recv(1)
            except Exception:
                pass

    return _Server(handle)


@pytest.fixture
def tls13_server(tmp_path):
    """Real OpenSSL TLS 1.3 server limited to classical secp256r1."""
    s = _tls_server(tmp_path, curve="prime256v1")
    yield s
    s.close()


@pytest.fixture
def tls13_openssl_default(tmp_path):
    """Real OpenSSL server with its default groups (OpenSSL 3.5+ prefers X25519MLKEM768)."""
    s = _tls_server(tmp_path)
    yield s
    s.close()


@pytest.fixture
def tls12_server(tmp_path):
    s = _tls_server(tmp_path, max_version=ssl.TLSVersion.TLSv1_2, key_type="ec")
    yield s
    s.close()


def server_hello(group: int, version: int = 0x0304) -> bytes:
    """A minimal TLS 1.3 ServerHello choosing ``group``."""
    exts = struct.pack("!HHH", 0x002B, 2, version)
    share = b"\x00" * 1120
    exts += struct.pack("!HHHH", 0x0033, 4 + len(share), group, len(share)) + share
    body = struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x20" + b"\x00" * 32 + struct.pack("!H", 0x1302) + b"\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


@pytest.fixture
def pq_server():
    """Pretends to be a post-quantum TLS server: always picks X25519MLKEM768 if offered."""

    def handle(conn):
        data = conn.recv(65536)
        if b"\x11\xec" in data:
            conn.sendall(server_hello(0x11EC))
        else:
            conn.sendall(server_hello(0x001D))

    s = _Server(handle)
    yield s
    s.close()


@pytest.fixture
def pq_not_preferred_server():
    """Supports X25519MLKEM768 but picks x25519 whenever the client also offers it."""

    def handle(conn):
        data = conn.recv(65536)
        offers_classic = b"\x00\x1d\x00\x20" in data  # an x25519 key share
        conn.sendall(server_hello(0x001D if offers_classic else 0x11EC))

    s = _Server(handle)
    yield s
    s.close()


def kexinit(kex: list[str], hostkey: list[str]) -> bytes:
    lists = [kex, hostkey, ["aes256-gcm@openssh.com"], ["aes256-gcm@openssh.com"], ["hmac-sha2-256"], ["hmac-sha2-256"],
             ["none"], ["none"], [], []]
    payload = b"\x14" + b"\x00" * 16
    for lst in lists:
        raw = ",".join(lst).encode()
        payload += struct.pack("!I", len(raw)) + raw
    payload += b"\x00" + b"\x00" * 4
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def _ssh_server(kex, hostkey):
    def handle(conn):
        conn.sendall(b"SSH-2.0-OpenSSH_9.9 test\r\n")
        conn.recv(256)
        conn.sendall(kexinit(kex, hostkey))
    return _Server(handle)


@pytest.fixture
def ssh_pq_server():
    s = _ssh_server(["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ext-info-s"],
                    ["ssh-ed25519", "rsa-sha2-512"])
    yield s
    s.close()


@pytest.fixture
def ssh_classic_server():
    s = _ssh_server(["curve25519-sha256", "diffie-hellman-group14-sha256"], ["ssh-rsa", "ecdsa-sha2-nistp256"])
    yield s
    s.close()
