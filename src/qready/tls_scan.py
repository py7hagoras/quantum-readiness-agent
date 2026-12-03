"""Scan a TLS endpoint for quantum readiness."""

from __future__ import annotations

import socket
import ssl

from cryptography import x509

from . import tls_probe as tp
from .algorithms import QuantumStatus, cipher_status, tls_group
from .certs import analyze_certificate
from .models import AssetResult, Finding, Severity

CIPHER_NAMES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE_ECDSA_AES_128_GCM_SHA256", 0xC02F: "ECDHE_RSA_AES_128_GCM_SHA256",
    0xC02C: "ECDHE_ECDSA_AES_256_GCM_SHA384", 0xC030: "ECDHE_RSA_AES_256_GCM_SHA384",
    0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305", 0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305",
    0x009E: "DHE_RSA_AES_128_GCM_SHA256", 0x009F: "DHE_RSA_AES_256_GCM_SHA384",
    0x009C: "RSA_AES_128_GCM_SHA256", 0x009D: "RSA_AES_256_GCM_SHA384",
}

PQ_OFFER = [tp.X25519MLKEM768, tp.SECP256R1MLKEM768, tp.SECP384R1MLKEM1024, tp.MLKEM768, tp.MLKEM1024]
BROWSER_OFFER = [tp.X25519MLKEM768, tp.X25519, tp.SECP256R1, tp.SECP384R1]

HNDL = ("Anyone recording this traffic today could decrypt it once a large quantum computer exists "
        "(harvest now, decrypt later).")


def fetch_chain(host: str, port: int, server_name: str, timeout: float) -> tuple[list[x509.Certificate], dict]:
    """Complete a normal handshake with the local OpenSSL and return the presented chain."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    info: dict = {}
    with socket.create_connection((host, port), timeout=timeout) as raw:
        sni = None if tp._is_ip(server_name) else server_name
        with ctx.wrap_socket(raw, server_hostname=sni) as s:
            info["openssl_version"] = s.version()
            info["openssl_cipher"] = (s.cipher() or ("",))[0]
            chain = []
            if hasattr(s, "get_unverified_chain"):
                for c in s.get_unverified_chain() or []:
                    der = c.public_bytes(ssl.ENCODING_DER) if hasattr(c, "public_bytes") else c
                    chain.append(x509.load_der_x509_certificate(der))
            if not chain:
                der = s.getpeercert(binary_form=True)
                if der:
                    chain.append(x509.load_der_x509_certificate(der))
    # Is it trusted by the system store? (informational)
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with vctx.wrap_socket(raw, server_hostname=server_name):
                info["trusted"] = True
    except ssl.SSLCertVerificationError as exc:
        info["trusted"] = False
        info["trust_error"] = exc.verify_message
    except Exception:
        pass
    return chain, info


def _role(i: int, cert: x509.Certificate, n: int) -> str:
    if i == 0:
        return "leaf"
    return "root" if cert.subject == cert.issuer else "intermediate"


def scan_tls(host: str, port: int = 443, server_name: str | None = None, timeout: float = 8.0) -> AssetResult:
    sni = server_name or host
    asset = f"tls://{host}:{port}"
    res = AssetResult(asset=asset, source="tls")

    pq = tp.probe(host, port, PQ_OFFER, [tp.X25519MLKEM768], sni, timeout)
    if pq.outcome in ("error", "no_tls"):
        res.ok = False
        res.error = pq.error
        return res
    browser = tp.probe(host, port, BROWSER_OFFER, [tp.X25519MLKEM768, tp.X25519], sni, timeout)

    pq_group = pq.selected_group if pq.outcome in ("server_hello", "hello_retry") and pq.version == "TLS 1.3" else None
    if pq_group is not None and tls_group(pq_group)[1] not in (QuantumStatus.HYBRID, QuantumStatus.PQC):
        pq_group = None
    res.facts["pq_probe"] = {"outcome": pq.outcome, "version": pq.version, "alert": pq.alert,
                             "group": tls_group(pq.selected_group)[0] if pq.selected_group else None}

    version = browser.version or pq.version
    res.facts["tls_version"] = version
    chosen = None
    if browser.outcome in ("server_hello", "hello_retry"):
        if browser.version == "TLS 1.3":
            chosen = browser.selected_group
        elif browser.tls12_curve is not None:
            chosen = browser.tls12_curve
    res.facts["negotiated_group"] = tls_group(chosen)[0] if chosen is not None else (browser.tls12_kex or None)
    if browser.cipher_suite is not None:
        res.facts["cipher_suite"] = CIPHER_NAMES.get(browser.cipher_suite, f"0x{browser.cipher_suite:04x}")
    res.facts["pq_groups_supported"] = [tls_group(pq_group)[0]] if pq_group else []

    # --- Key exchange: the "harvest now, decrypt later" exposure -------------
    if pq_group is not None:
        name = tls_group(pq_group)[0]
        if chosen == pq_group or (chosen is not None and tls_group(chosen)[1] in (QuantumStatus.HYBRID, QuantumStatus.PQC)):
            res.findings.append(Finding(asset, "tls", "key-exchange", tls_group(chosen)[0], tls_group(chosen)[1], Severity.INFO,
                                        f"Post-quantum key exchange in use ({tls_group(chosen)[0]})",
                                        detail="Modern clients get hybrid classical + ML-KEM key exchange. Session keys "
                                               "are protected against harvest-now-decrypt-later."))
        else:
            got = tls_group(chosen)[0] if chosen is not None else "classical"
            res.findings.append(Finding(asset, "tls", "key-exchange", got, QuantumStatus.VULNERABLE, Severity.MEDIUM,
                                        f"{name} is supported but the server prefers {got}",
                                        detail="A client offering both a hybrid post-quantum group and a classical one "
                                               f"ends up with {got}. " + HNDL,
                                        recommendation=f"Put {name} first in the server's group preference list."))
    else:
        got = res.facts["negotiated_group"] or "unknown"
        detail = HNDL
        rec = ("Enable hybrid key exchange X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, nginx/Caddy built on "
               "them, or terminate TLS at a CDN/load balancer that supports it).")
        if browser.version and browser.version != "TLS 1.3":
            rec = "Enable TLS 1.3 first (post-quantum key exchange needs it), then " + rec[0].lower() + rec[1:]
        sev = Severity.HIGH
        if browser.tls12_kex == "RSA":
            got = "RSA key transport"
            detail = "The session key is encrypted straight to the server's RSA key, with no forward secrecy. " + HNDL
            sev = Severity.CRITICAL
        res.findings.append(Finding(asset, "tls", "key-exchange", got, QuantumStatus.VULNERABLE, sev,
                                    f"No post-quantum key exchange (negotiated {got})", detail=detail,
                                    recommendation=rec))

    if browser.version and browser.version != "TLS 1.3":
        res.findings.append(Finding(asset, "tls", "protocol", browser.version, QuantumStatus.VULNERABLE, Severity.MEDIUM,
                                    f"TLS 1.3 not offered (server chose {browser.version})",
                                    detail="Hybrid post-quantum key exchange is only defined for TLS 1.3.",
                                    recommendation="Enable TLS 1.3."))

    suite = res.facts.get("cipher_suite")
    if suite:
        st = cipher_status(suite)
        if st == QuantumStatus.WEAKENED:
            res.findings.append(Finding(asset, "tls", "encryption", suite, st, Severity.LOW,
                                        "Preferred cipher uses AES-128",
                                        detail="Grover's algorithm halves symmetric strength: AES-128 drops to roughly "
                                               "64-bit quantum security. Not urgent, but AES-256 is the safe choice.",
                                        recommendation="Prefer TLS_AES_256_GCM_SHA384 / ChaCha20-Poly1305."))
        elif st == QuantumStatus.BROKEN:
            res.findings.append(Finding(asset, "tls", "encryption", suite, st, Severity.HIGH,
                                        f"Weak cipher suite {suite}", recommendation="Disable it."))

    # --- Certificates (authentication) ----------------------------------------
    chain = []
    try:
        chain, info = fetch_chain(host, port, sni, timeout)
        res.facts.update(info)
    except Exception as exc:  # local OpenSSL may refuse something the raw probe accepted
        res.facts["chain_error"] = str(exc)
        chain = [x509.load_der_x509_certificate(d) for d in browser.certificates]
    certs = []
    for i, cert in enumerate(chain):
        facts, findings = analyze_certificate(cert, asset, "tls", _role(i, cert, len(chain)))
        facts["role"] = _role(i, cert, len(chain))
        certs.append(facts)
        res.findings.extend(findings)
    res.facts["certificates"] = certs
    return res
