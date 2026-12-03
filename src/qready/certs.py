"""Describe X.509 certificates and keys in quantum-readiness terms."""

from __future__ import annotations

import datetime as dt
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519

from .algorithms import NIST_DEPRECATE_YEAR, NIST_DISALLOW_YEAR, QuantumStatus, hash_status, public_key_status
from .models import Finding, Severity

# OIDs for post-quantum signature algorithms (FIPS 204 / FIPS 205)
PQC_SIG_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{n}": f"SLH-DSA ({n})" for n in range(20, 32)},
}


def describe_public_key(key: Any) -> str:
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA-{key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC-{key.curve.name}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(key, x25519.X25519PublicKey):
        return "X25519"
    if isinstance(key, x448.X448PublicKey):
        return "X448"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA-{key.key_size}"
    if isinstance(key, dh.DHPublicKey):
        return f"DH-{key.key_size}"
    name = type(key).__name__
    for marker, label in (("MLDSA", "ML-DSA"), ("SLHDSA", "SLH-DSA"), ("MLKEM", "ML-KEM")):
        if marker in name.upper():
            return label
    return name


def _cert_public_key(cert: x509.Certificate) -> str:
    try:
        return describe_public_key(cert.public_key())
    except Exception:  # unsupported key type (e.g. PQC OID unknown to this build)
        oid = cert.public_key_algorithm_oid.dotted_string
        return PQC_SIG_OIDS.get(oid, f"OID {oid}")


def _cert_sig_alg(cert: x509.Certificate) -> tuple[str, str]:
    oid = cert.signature_algorithm_oid.dotted_string
    if oid in PQC_SIG_OIDS:
        return PQC_SIG_OIDS[oid], ""
    name = getattr(cert.signature_algorithm_oid, "_name", oid)
    h = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    return name, h


def _not_after(cert: x509.Certificate) -> dt.datetime:
    return getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=dt.timezone.utc)


def cert_facts(cert: x509.Certificate) -> dict[str, Any]:
    sig, h = _cert_sig_alg(cert)
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        bc = False
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "public_key": _cert_public_key(cert),
        "signature_algorithm": sig,
        "signature_hash": h,
        "not_after": _not_after(cert).date().isoformat(),
        "is_ca": bc,
        "self_signed": cert.subject == cert.issuer,
    }


def analyze_certificate(cert: x509.Certificate, asset: str, source: str, role: str = "certificate",
                        location: str = "") -> tuple[dict[str, Any], list[Finding]]:
    """Return (facts, findings) for one certificate. ``role`` is leaf/intermediate/root/certificate."""
    facts = cert_facts(cert)
    findings: list[Finding] = []
    key = facts["public_key"]
    status = public_key_status(key)
    expires = _not_after(cert)
    who = facts["subject"] or "(no subject)"

    if status == QuantumStatus.PQC:
        findings.append(Finding(asset, source, "certificate", key, QuantumStatus.PQC, Severity.INFO,
                                f"{role.capitalize()} certificate uses post-quantum key {key}",
                                detail=who, location=location))
    elif status == QuantumStatus.VULNERABLE:
        sev = Severity.MEDIUM
        why = (f"{key} signatures can be forged by a large quantum computer (Shor). "
               f"NIST plans to deprecate these algorithms after {NIST_DEPRECATE_YEAR} and disallow them after {NIST_DISALLOW_YEAR}.")
        if expires.year >= NIST_DISALLOW_YEAR:
            sev = Severity.HIGH
            why += f" This certificate is valid until {expires.date()}, past the {NIST_DISALLOW_YEAR} cut-off."
        elif expires.year >= NIST_DEPRECATE_YEAR:
            why += f" It is valid until {expires.date()}, past the {NIST_DEPRECATE_YEAR} deprecation date."
        elif role in ("root", "intermediate"):
            sev = Severity.LOW  # CA keys move with the public PKI ecosystem
        if key.startswith("RSA-") and int(key.split("-")[1]) < 2048:
            sev = Severity.HIGH
            why += " The key is also below 2048 bits, which is weak even against classical attacks."
        findings.append(Finding(
            asset, source, "certificate", key, status, sev,
            f"{role.capitalize()} certificate key is quantum-vulnerable ({key})",
            detail=f"{who}. {why}",
            recommendation=("Plan to re-issue with ML-DSA (FIPS 204) or a composite/hybrid certificate once your CA "
                            "and clients support it; keep certificate lifetimes short and automate renewal (crypto agility)."),
            location=location, extra={"not_after": facts["not_after"], "role": role}))

    h = facts["signature_hash"]
    if h and hash_status(h) == QuantumStatus.BROKEN and not facts["self_signed"]:
        findings.append(Finding(asset, source, "certificate", f"{facts['signature_algorithm']}", QuantumStatus.BROKEN,
                                Severity.HIGH, f"{role.capitalize()} certificate is signed with {h.upper()}",
                                detail=f"{who}. {h.upper()} is already broken classically.",
                                recommendation="Re-issue with SHA-256 or stronger.", location=location))
    if expires < dt.datetime.now(dt.timezone.utc):
        findings.append(Finding(asset, source, "certificate", key, status, Severity.MEDIUM,
                                f"{role.capitalize()} certificate has expired", detail=f"{who}, expired {expires.date()}",
                                recommendation="Renew or remove the certificate.", location=location))
    return facts, findings
