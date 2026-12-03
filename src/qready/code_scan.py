"""Find cryptography usage in source code and dependency manifests.

This is pattern matching, not a full program analysis: it tells you *where to
look*, which is what a cryptographic inventory needs first.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .algorithms import QuantumStatus
from .models import AssetResult, Finding, Severity

V, W, B, P = QuantumStatus.VULNERABLE, QuantumStatus.WEAKENED, QuantumStatus.BROKEN, QuantumStatus.PQC

SOURCE_EXT = {".py", ".java", ".kt", ".scala", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".c", ".cc",
              ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".swift", ".m", ".conf", ".cnf", ".yaml", ".yml", ".toml",
              ".tf", ".sh", ".ini"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "Pipfile", "package.json", "go.mod", "Cargo.toml", "pom.xml",
             "build.gradle", "build.gradle.kts", "Gemfile", "composer.json"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", "vendor", "target",
             ".mypy_cache", ".pytest_cache", "site-packages"}
MAX_FILE = 1_000_000


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern
    algorithm: str
    category: str
    status: QuantumStatus
    severity: Severity
    advice: str


def _r(id_, pat, alg, cat, status, sev, advice=""):
    return Rule(id_, re.compile(pat), alg, cat, status, sev, advice)


KEM_ADVICE = "Move key establishment to ML-KEM (FIPS 203), ideally hybrid X25519+ML-KEM-768 during the transition."
SIG_ADVICE = "Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); hide the algorithm behind a config switch (crypto agility)."
RSA_ENC_ADVICE = "RSA encryption protects data that can be harvested now and decrypted later. Replace with ML-KEM + AES-256-GCM (hybrid KEM-DEM)."

RULES: list[Rule] = [
    # ---- RSA --------------------------------------------------------------------------------
    _r("rsa-encrypt", r"(?i)(RSA/(ECB|NONE)/|RSA[_-]?OAEP|PKCS1_OAEP|PKCS1_v1_5\.new|publicEncrypt\(|RSA_public_encrypt|"
       r"padding\.OAEP|EncryptOAEP|EncryptPKCS1v15|RSAEncryptionPadding)", "RSA encryption", "encryption", V, Severity.HIGH, RSA_ENC_ADVICE),
    _r("rsa-keygen", r"(rsa\.generate_private_key|RSA\.generate\(|KeyPairGenerator\.getInstance\(\s*\"RSA\"|"
       r"generateKeyPair(Sync)?\(\s*['\"]rsa['\"]|rsa\.GenerateKey|RSA_generate_key|EVP_PKEY_RSA\b|RSA\.Create\(|"
       r"new RSACryptoServiceProvider|RsaPrivateKey::new|NodeRSA|new JSEncrypt|OpenSSL::PKey::RSA\.(new|generate)|"
       r"openssl_pkey_new|genrsa)", "RSA", "signature", V, Severity.MEDIUM, SIG_ADVICE),
    _r("rsa-sign", r"(?i)(SHA\d+withRSA|RS256|RS384|RS512|PS256|PS384|PS512|RSASSA|rsa_pss|SignPKCS1v15|SignPSS|"
       r"pkcs1_15\.new|RSA-SHA\d+)", "RSA signature", "signature", V, Severity.MEDIUM, SIG_ADVICE),
    # ---- Elliptic curves ----------------------------------------------------------------------
    _r("ecdh", r"(?i)(ECDH\b|ECDHE|createECDH|ecdh\.(P256|P384|P521|X25519)\(|KeyAgreement\.getInstance\(\s*\"(ECDH|XDH|X25519)\"|"
       r"ec\.ECDH\(|X25519PrivateKey|X448PrivateKey|x25519_dalek|curve25519\.X25519|ECDiffieHellman|"
       r"name:\s*['\"]ECDH['\"]|EVP_PKEY_X25519|nacl\.box|crypto_box|sodium_crypto_box)", "ECDH / X25519", "key-exchange", V,
       Severity.HIGH, KEM_ADVICE),
    _r("ecdsa", r"(?i)(ECDSA|ec\.generate_private_key|ECC\.generate|KeyPairGenerator\.getInstance\(\s*\"EC\"|"
       r"generateKeyPair(Sync)?\(\s*['\"]ec['\"]|SHA\d+withECDSA|ES256|ES384|ES512|secp256k1|secp256r1|prime256v1|"
       r"EC_KEY_new|EVP_PKEY_EC\b|p256::|p384::|elliptic\.ec\(|new EC\()", "ECDSA / ECC", "signature", V, Severity.MEDIUM, SIG_ADVICE),
    _r("eddsa", r"(?i)(Ed25519|Ed448|EdDSA|ed25519_dalek|nacl\.sign|crypto_sign)", "EdDSA", "signature", V, Severity.MEDIUM, SIG_ADVICE),
    # ---- Finite-field DH / DSA ---------------------------------------------------------------
    _r("dh", r"(?i)(dh\.generate_parameters|createDiffieHellman|DiffieHellman|KeyAgreement\.getInstance\(\s*\"DH\"|"
       r"DH_new|EVP_PKEY_DH\b|ffdhe\d+|dhparam|DHE-RSA)", "Diffie-Hellman", "key-exchange", V, Severity.HIGH, KEM_ADVICE),
    _r("dsa", r"(dsa\.generate_private_key|DSA\.generate|KeyPairGenerator\.getInstance\(\s*\"DSA\"|SHA\d+withDSA|"
       r"DSA_generate|EVP_PKEY_DSA\b|\bssh-dss\b)", "DSA", "signature", V, Severity.HIGH, "DSA is deprecated even classically. " + SIG_ADVICE),
    # ---- Classically weak (fix these anyway) -------------------------------------------------
    _r("md5", r"(?i)(hashlib\.md5|MessageDigest\.getInstance\(\s*\"MD5\"|createHash\(\s*['\"]md5['\"]|md5\.New\(|\bMD5\(|"
       r"MD5\.Create|Digest::MD5)", "MD5", "hash", B, Severity.MEDIUM, "MD5 is broken classically; use SHA-256 or SHA-3."),
    _r("sha1", r"(?i)(hashlib\.sha1|MessageDigest\.getInstance\(\s*\"SHA-?1\"|createHash\(\s*['\"]sha1['\"]|sha1\.New\(|"
       r"SHA1\.Create|Digest::SHA1|\bSHA1withRSA)", "SHA-1", "hash", B, Severity.MEDIUM, "SHA-1 is broken for collisions; use SHA-256+."),
    _r("des-rc4", r"(?i)(\bDESede\b|\b3DES\b|TripleDES|\bDES\.new|Cipher\.getInstance\(\s*\"DES|des-ede3|\bRC4\b|ARC4|createCipheriv\(\s*['\"](des|rc4))",
       "DES / 3DES / RC4", "encryption", B, Severity.HIGH, "Replace with AES-256-GCM or ChaCha20-Poly1305."),
    _r("aes128", r"(?i)(AES[-_/]?128|aes-128-(gcm|cbc|ctr)|AES128GCM|key_size\s*=\s*128\b|keysize\s*=\s*16\b|"
       r"KeyGenerator.*\.init\(\s*128\s*\))", "AES-128", "encryption", W, Severity.LOW,
       "Grover's algorithm reduces AES-128 to ~64-bit quantum security. Prefer AES-256 for long-lived data."),
    # ---- Post-quantum (good news) ------------------------------------------------------------
    _r("pqc", r"(?i)(ML[-_]?KEM|MLKEM\d*|Kyber\d*|ML[-_]?DSA|MLDSA\d*|Dilithium\d*|SLH[-_]?DSA|SPHINCS|Falcon-?\d+|liboqs|"
       r"\boqs\b|X25519MLKEM768|mlkem768x25519|sntrup761|crypto/mlkem|\bHQC\b)", "Post-quantum algorithm", "pqc", P,
       Severity.INFO, ""),
]

# Libraries whose presence in a manifest signals classical public-key crypto
DEP_RULES: list[tuple[re.Pattern, str, QuantumStatus, Severity, str]] = [
    (re.compile(r"(?im)^\s*['\"]?(rsa|node-rsa|jsencrypt|jsrsasign|python-jose|PyJWT|jsonwebtoken|ecdsa|elliptic|tweetnacl|"
                r"libsodium|pynacl|paramiko|bouncycastle|bcprov[\w-]*|golang\.org/x/crypto|ring|rsa|p256|ed25519-dalek|"
                r"x25519-dalek|pycryptodome|pycryptodomex|M2Crypto|pyOpenSSL|node-forge)['\"]?\s*[=<>~!:@\s\"',]"),
     "classical public-key crypto library", V, Severity.LOW,
     "This dependency provides quantum-vulnerable algorithms. Check how it is used and whether its maintainers ship PQC."),
    (re.compile(r"(?im)(liboqs|oqs-provider|liboqs-python|pqcrypto|@noble/post-quantum|circl|ml-kem|ml-dsa|crystals-kyber|"
                r"crystals-dilithium|pqclean|kyber-py|dilithium-py)"),
     "post-quantum library", P, Severity.INFO, ""),
]

COMMENT_ONLY = re.compile(r"^\s*(#|//|\*|/\*|--|;)")


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in SOURCE_EXT or fn in MANIFESTS:
                yield p


def scan_code(root: str | Path) -> list[AssetResult]:
    root = Path(root)
    base = root.parent if root.is_file() else root
    results: list[AssetResult] = []
    for path in _iter_files(root):
        try:
            if path.stat().st_size > MAX_FILE:
                continue
            text = path.read_text("utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(base))
        asset = f"code:{rel}"
        hits: dict[str, tuple[Rule | None, int, int, str]] = {}  # key -> (rule, first line, count, snippet)

        if path.name in MANIFESTS:
            for pat, alg, status, sev, advice in DEP_RULES:
                for m in pat.finditer(text):
                    line = text.count("\n", 0, m.start()) + 1
                    dep = m.group(1) if m.groups() else m.group(0)
                    key = f"dep:{dep.lower()}"
                    if key not in hits:
                        hits[key] = (Rule(key, pat, dep, "dependency", status, sev, advice + "\x00" + alg), line, 1, dep)
        else:
            for n, line in enumerate(text.splitlines(), 1):
                if len(line) > 2000:
                    continue
                comment = bool(COMMENT_ONLY.match(line))
                for rule in RULES:
                    if comment and rule.status != P:
                        continue  # a comment mentioning RSA is not RSA usage
                    if rule.pattern.search(line):
                        if rule.id in hits:
                            r, first, cnt, snip = hits[rule.id]
                            hits[rule.id] = (r, first, cnt + 1, snip)
                        else:
                            hits[rule.id] = (rule, n, 1, line.strip()[:160])

        if not hits:
            continue
        res = AssetResult(asset=asset, source="code")
        for rule_id, (rule, first, cnt, snip) in hits.items():
            assert rule is not None
            sev = rule.severity
            advice = rule.advice
            title = (f"{rule.algorithm} used" if rule.status != P else "Post-quantum cryptography in use")
            detail = f"{cnt} occurrence(s); first: {snip}"
            if rule.category == "dependency":
                advice, kind = advice.split("\x00")
                title, detail = f"Dependency {rule.algorithm} ({kind})", ""
            res.findings.append(Finding(
                asset, "code", rule.category, rule.algorithm, rule.status, sev, title,
                detail=detail, recommendation=advice,
                location=f"{rel}:{first}", extra={"rule": rule_id, "count": cnt}))
        results.append(res)
    return results
