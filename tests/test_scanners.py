from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from qready import tls_probe as tp
from qready.agent import Target, parse_target, run
from qready.algorithms import QuantumStatus
from qready.cli import main
from qready.code_scan import scan_code
from qready.file_scan import scan_files
from qready.models import Severity
from qready.report import to_cbom, to_html, to_markdown
from qready.scoring import migration_plan, summarize
from qready.ssh_scan import scan_ssh
from qready.tls_scan import scan_tls

from .conftest import make_cert, server_hello


# --------------------------------------------------------------------------- TLS
def test_client_hello_is_well_formed():
    hello = tp.build_client_hello("example.com", [tp.X25519MLKEM768, tp.X25519], [tp.X25519MLKEM768, tp.X25519])
    assert hello[0] == 0x16 and int.from_bytes(hello[3:5], "big") == len(hello) - 5
    assert b"example.com" in hello and b"\x11\xec\x04\xc0" in hello  # group 0x11EC with a 1216-byte share


def test_parse_server_hello_and_hrr():
    rec = server_hello(0x11EC)
    res = tp.parse_server_hello(rec[9:])
    assert res.outcome == "server_hello" and res.version == "TLS 1.3" and res.selected_group == 0x11EC
    hrr = bytearray(rec[9:])
    hrr[2:34] = tp.HRR_RANDOM
    assert tp.parse_server_hello(bytes(hrr)).outcome == "hello_retry"


def test_tls13_classical_server(tls13_server):
    r = scan_tls("127.0.0.1", tls13_server.port, server_name="localhost")
    assert r.ok, r.error
    assert r.facts["tls_version"] == "TLS 1.3"
    assert r.facts["negotiated_group"] == "secp256r1"
    assert r.facts["pq_groups_supported"] == []
    kx = [f for f in r.findings if f.category == "key-exchange"]
    assert kx[0].severity == Severity.HIGH and kx[0].status == QuantumStatus.VULNERABLE
    assert r.facts["certificates"][0]["public_key"] == "RSA-2048"
    assert any(f.category == "certificate" for f in r.findings)


def test_tls12_server(tls12_server):
    r = scan_tls("127.0.0.1", tls12_server.port, server_name="localhost")
    assert r.ok
    assert r.facts["tls_version"] == "TLS 1.2"
    assert r.facts["negotiated_group"] in ("x25519", "secp256r1")
    titles = [f.title for f in r.findings]
    assert any("TLS 1.3 not offered" in t for t in titles)
    assert r.facts["certificates"][0]["public_key"] == "EC-secp256r1"


def test_pq_server(pq_server):
    r = scan_tls("127.0.0.1", pq_server.port)
    assert r.facts["pq_groups_supported"] == ["X25519MLKEM768"]
    kx = [f for f in r.findings if f.category == "key-exchange"][0]
    assert kx.severity == Severity.INFO and kx.status == QuantumStatus.HYBRID


def test_real_openssl_pq(tls13_openssl_default):
    import ssl
    import pytest
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        pytest.skip("needs OpenSSL 3.5+ for ML-KEM")
    r = scan_tls("127.0.0.1", tls13_openssl_default.port, server_name="localhost")
    assert r.facts["negotiated_group"] == "X25519MLKEM768"
    assert [f.severity for f in r.findings if f.category == "key-exchange"] == [Severity.INFO]


def test_pq_supported_not_preferred(pq_not_preferred_server):
    r = scan_tls("127.0.0.1", pq_not_preferred_server.port)
    kx = [f for f in r.findings if f.category == "key-exchange"][0]
    assert kx.severity == Severity.MEDIUM and "prefers x25519" in kx.title


def test_closed_port():
    r = scan_tls("127.0.0.1", 1, timeout=2)
    assert not r.ok and r.error


# --------------------------------------------------------------------------- SSH
def test_ssh_pq(ssh_pq_server):
    r = scan_ssh("127.0.0.1", ssh_pq_server.port)
    assert r.ok and r.facts["banner"].startswith("SSH-2.0-OpenSSH_9.9")
    kx = [f for f in r.findings if f.category == "key-exchange"]
    assert kx[0].severity == Severity.INFO
    assert any(f.category == "signature" for f in r.findings)


def test_ssh_classic(ssh_classic_server):
    r = scan_ssh("127.0.0.1", ssh_classic_server.port)
    sev = {f.title: f.severity for f in r.findings}
    assert sev["No post-quantum SSH key exchange"] == Severity.HIGH
    assert "Legacy SHA-1 host key signatures offered" in sev


# --------------------------------------------------------------------------- files & code
def test_file_scan(tmp_path):
    make_cert(tmp_path, "rsa", years=12, name="longlived")
    make_cert(tmp_path, "ec", years=1, name="short")
    k = ed25519.Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    (tmp_path / "authorized_keys").write_text(pub + " me@laptop\n")
    results = scan_files(tmp_path)
    findings = [f for r in results for f in r.findings]
    long_cert = [f for f in findings if "longlived" in f.asset and f.category == "certificate"]
    assert long_cert and long_cert[0].severity == Severity.HIGH  # valid past 2035
    assert any(f.algorithm == "Ed25519" and "authorized_keys" in f.asset for f in findings)
    assert any(f.algorithm == "EC-secp256r1" for f in findings)
    # key material never ends up in the results
    blob = json.dumps([r.to_dict() for r in results])
    assert "PRIVATE KEY" not in blob and pub.split()[1] not in blob


def test_code_scan(tmp_path):
    (tmp_path / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding\n"
        "# rsa.generate_private_key in a comment should be ignored\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "ct = key.public_key().encrypt(b'x', padding.OAEP(mgf=None, algorithm=None, label=None))\n"
        "import hashlib; hashlib.md5(b'x')\n")
    (tmp_path / "server.go").write_text('import "crypto/mlkem"\nk, _ := ecdh.X25519().GenerateKey(rand.Reader)\n')
    (tmp_path / "requirements.txt").write_text("pycryptodome==3.20\nliboqs-python==0.10\n")
    results = scan_code(tmp_path)
    by = {(f.asset, f.algorithm): f for r in results for f in r.findings}
    assert by[("code:app.py", "RSA")].location == "app.py:3"
    assert by[("code:app.py", "RSA encryption")].severity == Severity.HIGH
    assert ("code:app.py", "MD5") in by
    assert by[("code:server.go", "Post-quantum algorithm")].status == QuantumStatus.PQC
    assert by[("code:server.go", "ECDH / X25519")].category == "key-exchange"
    assert any("pycryptodome" in a for _, a in by) and any("liboqs" in a for _, a in by)


# --------------------------------------------------------------------------- agent, scoring, reports, CLI
def test_parse_target():
    assert parse_target("example.com") == Target("host", "example.com")
    assert parse_target("example.com:8443") == Target("tls", "example.com", 8443)
    assert parse_target("ssh://git.example.com") == Target("ssh", "git.example.com", 22)
    assert parse_target("https://example.com/path") == Target("tls", "example.com", 443)
    assert parse_target("imaps://mail.example.com") == Target("tls", "mail.example.com", 993)
    assert parse_target("./src").kind == "path"


def test_end_to_end(tmp_path, tls13_server, pq_server, ssh_classic_server):
    make_cert(tmp_path, "rsa")
    results = run([Target("tls", "127.0.0.1", tls13_server.port), Target("tls", "127.0.0.1", pq_server.port),
                   Target("ssh", "127.0.0.1", ssh_classic_server.port), Target("path", path=str(tmp_path))])
    s = summarize(results)
    assert 0 < s.score < 100
    assert len(s.pq_key_exchange) == 1 and len(s.no_pq_key_exchange) == 2
    plan = migration_plan(results)
    assert plan[0].priority == 1
    html = to_html(results, s)
    assert "<title>Quantum readiness report</title>" in html and "X25519MLKEM768" in html
    assert "## Migration plan" in to_markdown(results, s)
    cbom = json.loads(to_cbom(results))
    assert cbom["bomFormat"] == "CycloneDX" and cbom["components"]


def test_cli(tmp_path, tls13_server, capsys):
    out = tmp_path / "r.json"
    rc = main(["scan", f"tls://127.0.0.1:{tls13_server.port}", "--json", str(out), "--html", str(tmp_path / "r.html"),
               "--fail-under", "99"])
    assert rc == 2
    data = json.loads(out.read_text())
    assert data["assets"][0]["facts"]["negotiated_group"] == "secp256r1"
    assert "Quantum readiness score" in capsys.readouterr().out
