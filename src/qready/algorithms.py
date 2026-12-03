"""Knowledge base: how each cryptographic algorithm fares against a quantum attacker.

Background
----------
* Shor's algorithm breaks RSA, finite-field Diffie-Hellman, DSA and every
  elliptic-curve scheme (ECDH, ECDSA, EdDSA, X25519). These are QUANTUM-VULNERABLE.
* Grover's algorithm only gives a square-root speed-up against symmetric
  ciphers and hashes. AES-256 / SHA-384+ stay strong; AES-128 is "weakened".
* NIST post-quantum standards: FIPS 203 ML-KEM (Kyber), FIPS 204 ML-DSA
  (Dilithium), FIPS 205 SLH-DSA (SPHINCS+). HQC was selected as a backup KEM.
* NIST IR 8547 (draft) plans to deprecate quantum-vulnerable public-key
  algorithms after 2030 and disallow them after 2035.
"""

from __future__ import annotations

from enum import Enum


class QuantumStatus(str, Enum):
    VULNERABLE = "quantum-vulnerable"  # broken by Shor
    WEAKENED = "weakened"  # Grover halves the effective strength
    SAFE = "quantum-safe"  # classical but strong enough (AES-256, SHA-384...)
    HYBRID = "hybrid-pqc"  # classical + PQC combined (e.g. X25519MLKEM768)
    PQC = "pqc"  # pure post-quantum standard
    BROKEN = "classically-broken"  # already weak today (MD5, RC4, DES...)
    UNKNOWN = "unknown"


NIST_DEPRECATE_YEAR = 2030
NIST_DISALLOW_YEAR = 2035

# --- TLS named groups (IANA "TLS Supported Groups" registry) -----------------
TLS_GROUPS: dict[int, tuple[str, QuantumStatus]] = {
    0x0017: ("secp256r1", QuantumStatus.VULNERABLE),
    0x0018: ("secp384r1", QuantumStatus.VULNERABLE),
    0x0019: ("secp521r1", QuantumStatus.VULNERABLE),
    0x001D: ("x25519", QuantumStatus.VULNERABLE),
    0x001E: ("x448", QuantumStatus.VULNERABLE),
    0x0100: ("ffdhe2048", QuantumStatus.VULNERABLE),
    0x0101: ("ffdhe3072", QuantumStatus.VULNERABLE),
    0x0102: ("ffdhe4096", QuantumStatus.VULNERABLE),
    0x0200: ("MLKEM512", QuantumStatus.PQC),
    0x0201: ("MLKEM768", QuantumStatus.PQC),
    0x0202: ("MLKEM1024", QuantumStatus.PQC),
    0x11EB: ("SecP256r1MLKEM768", QuantumStatus.HYBRID),
    0x11EC: ("X25519MLKEM768", QuantumStatus.HYBRID),
    0x11ED: ("SecP384r1MLKEM1024", QuantumStatus.HYBRID),
    0x6399: ("X25519Kyber768Draft00 (obsolete)", QuantumStatus.HYBRID),
}

PQ_TLS_GROUPS = [g for g, (_, s) in TLS_GROUPS.items() if s in (QuantumStatus.HYBRID, QuantumStatus.PQC)]


def tls_group(code: int) -> tuple[str, QuantumStatus]:
    return TLS_GROUPS.get(code, (f"unknown-0x{code:04x}", QuantumStatus.UNKNOWN))


# --- SSH key exchange and host key algorithms ---------------------------------
def ssh_kex_status(name: str) -> QuantumStatus:
    n = name.lower()
    if n.startswith(("ext-info", "kex-strict")):
        return QuantumStatus.UNKNOWN  # protocol markers, not algorithms
    if "mlkem" in n or "sntrup" in n or "kyber" in n:
        return QuantumStatus.HYBRID
    if n.startswith(("curve25519", "curve448", "ecdh", "diffie-hellman")):
        return QuantumStatus.VULNERABLE
    return QuantumStatus.UNKNOWN


def ssh_hostkey_status(name: str) -> QuantumStatus:
    n = name.lower()
    if "mldsa" in n or "ml-dsa" in n or "slh-dsa" in n or "sphincs" in n or "falcon" in n:
        return QuantumStatus.PQC
    if n.startswith(("ssh-rsa", "rsa-sha2", "ssh-dss", "ecdsa", "ssh-ed25519", "ssh-ed448", "sk-")) or "ed25519" in n or "ecdsa" in n:
        return QuantumStatus.VULNERABLE
    return QuantumStatus.UNKNOWN


# --- Signature / public key algorithms (certificates, keys) -------------------
def public_key_status(alg: str) -> QuantumStatus:
    a = alg.upper().replace("_", "-")
    if any(x in a for x in ("ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA", "DILITHIUM", "SPHINCS", "FALCON", "ML-KEM", "MLKEM")):
        return QuantumStatus.PQC
    if any(x in a for x in ("RSA", "DSA", "EC", "ED25519", "ED448", "X25519", "X448", "DH")):
        return QuantumStatus.VULNERABLE
    return QuantumStatus.UNKNOWN


def hash_status(name: str) -> QuantumStatus:
    n = name.lower().replace("-", "")
    if n in ("md5", "md4", "md2", "sha1"):
        return QuantumStatus.BROKEN
    if n in ("sha224", "sha256", "sha3256", "sha512224", "sha512256"):
        return QuantumStatus.SAFE  # collision resistance ~ 2^85 vs quantum; fine
    if n.startswith(("sha384", "sha512", "sha3", "shake", "blake")):
        return QuantumStatus.SAFE
    return QuantumStatus.UNKNOWN


def cipher_status(name: str) -> QuantumStatus:
    n = name.upper()
    if any(x in n for x in ("RC4", "DES", "NULL", "EXPORT", "RC2", "IDEA")):
        return QuantumStatus.BROKEN
    if "AES_128" in n or "AES128" in n or "AES-128" in n:
        return QuantumStatus.WEAKENED
    if "AES_256" in n or "AES256" in n or "AES-256" in n or "CHACHA20" in n:
        return QuantumStatus.SAFE
    return QuantumStatus.UNKNOWN
