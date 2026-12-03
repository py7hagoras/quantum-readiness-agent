# quantum-readiness-agent

[![CI](https://github.com/py7hagoras/quantum-readiness-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/py7hagoras/quantum-readiness-agent/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**`qready` finds the cryptography that a quantum computer will break, and tells you what to fix first.**

It is a defensive discovery tool. Point it at your servers, certificate stores and source code, and it builds a
cryptographic inventory, scores how ready you are for the post-quantum migration, and gives you a prioritised plan.

```text
$ qready scan example.com ssh://git.example.com ./my-service

╭──────────────────────────── qready ────────────────────────────╮
│ Quantum readiness score: 61/100 (grade D) — At risk            │
│ Assets scanned: 14                                             │
│ Findings: 3 high, 6 medium, 2 low, 3 info                      │
╰────────────────────────────────────────────────────────────────╯
                         Network endpoints
 Endpoint                  Protocol  Key exchange      PQC?  Cert / host key  Score
 tls://example.com:443     TLS 1.3   X25519MLKEM768    yes   EC-secp256r1     92
 ssh://git.example.com:22  OpenSSH_8.9  curve25519-sha256  no  ssh-ed25519    72
 ...
Migration plan
Now: protect data in transit from harvest-now-decrypt-later
  • No post-quantum SSH key exchange — ssh://git.example.com:22
    → Upgrade to OpenSSH 9.9+ and put mlkem768x25519-sha256 first in KexAlgorithms.
```

The output above is illustrative. See a real [sample HTML report](docs/sample-report.html) (from scanning `examples/demo-app`; download it and open it in a browser).

## Quick start

```bash
pip install git+https://github.com/py7hagoras/quantum-readiness-agent.git
qready scan cloudflare.com ssh://github.com --html report.html
```

## Why this matters

| Algorithm family | Used for | Quantum impact |
|---|---|---|
| RSA, Diffie-Hellman, ECDH/X25519, ECDSA, EdDSA | key exchange, signatures, certificates | **Broken** by Shor's algorithm on a large quantum computer |
| AES-128 | bulk encryption | Weakened by Grover's algorithm (≈64-bit quantum security) |
| AES-256, ChaCha20, SHA-256/384 | bulk encryption, hashing | Safe |
| ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | the NIST post-quantum standards | Safe |

**Harvest now, decrypt later:** an attacker can record encrypted traffic today and decrypt it once a capable
quantum computer exists. So key exchange is the urgent part: anything that must stay secret for years needs
post-quantum (in practice, hybrid X25519 + ML-KEM) key exchange now. Signatures matter later, because a forged
signature only helps an attacker once the quantum computer actually exists. NIST IR 8547 (draft) plans to
deprecate quantum-vulnerable public-key algorithms after 2030 and disallow them after 2035.

## What it checks

| Scanner | How | What it reports |
|---|---|---|
| **TLS** (`host`, `host:port`, `https://`, `imaps://` …) | Sends ordinary TLS ClientHellos, one offering only post-quantum groups and one offering what a modern browser offers, then hangs up. Completes one normal handshake to read the certificate chain. | Whether **X25519MLKEM768** (or SecP256r1MLKEM768, SecP384r1MLKEM1024, pure ML-KEM) is supported and whether the server actually prefers it; TLS version; cipher strength; certificate key and signature algorithms and expiry dates. Flags RSA key transport and missing TLS 1.3. |
| **SSH** (`ssh://host[:port]`) | Reads the server's banner and its KEXINIT algorithm list. Never logs in. | Whether `mlkem768x25519-sha256` or `sntrup761x25519-sha512` hybrid key exchange is offered; host key algorithms; legacy `ssh-rsa`/`ssh-dss`. |
| **Files** (any directory) | Parses PEM/DER certificates, CSRs, public and private keys, DH parameters, `authorized_keys`, `known_hosts`. | Algorithm and size of every key and certificate; certificates valid past 2030/2035; weak (<2048-bit) RSA; SHA-1/MD5 signatures; expired certificates. Key material is never printed or stored in reports. |
| **Code** (any directory) | Pattern matching across Python, Java/Kotlin, JS/TS, Go, Rust, C/C++, C#, Ruby, PHP, configs, plus dependency manifests. | RSA encryption and key generation, ECDH/X25519, DH, ECDSA/EdDSA, DSA, MD5/SHA-1, DES/3DES/RC4, AES-128, and **post-quantum usage** (ML-KEM, ML-DSA, liboqs, Go `crypto/mlkem`, `@noble/post-quantum` …). |

Results are scored per asset and overall (0–100, grade A–F, *PQC-ready / On track / At risk / Not ready*) and turned
into a four-step migration plan:

1. **Now:** protect data in transit from harvest-now-decrypt-later (key exchange, RSA encryption)
2. **Next:** long-lived keys and certificates (valid past 2035, weak keys)
3. **Plan:** signatures and remaining classical public-key crypto
4. **Hygiene:** classically broken algorithms and AES-128

## Install

Requires Python 3.10+.

```bash
pip install git+https://github.com/py7hagoras/quantum-readiness-agent.git
# with the optional AI analysis:
pip install "quantum-readiness-agent[ai] @ git+https://github.com/py7hagoras/quantum-readiness-agent.git"
```

Or from a clone: `pip install -e ".[dev]"`.

## Usage

```bash
qready scan example.com                       # TLS on 443
qready scan example.com --discover            # probe common TLS ports (443, 8443, 993, 995, 465, 636 …) and SSH 22
qready scan ssh://git.example.com             # SSH
qready scan mail.example.com:993 ./my-app     # an IMAPS endpoint and a source tree
qready scan /etc/ssl /etc/ssh                 # certificates and keys on this machine
qready scan -f examples/targets.txt           # a list of targets
```

Outputs:

```bash
qready scan example.com ./src \
  --html report.html \   # self-contained report, light and dark mode
  --md report.md \       # Markdown, for tickets and wikis
  --json report.json \   # everything, machine-readable
  --cbom cbom.json       # CycloneDX 1.6 Cryptography Bill of Materials
```

In CI, fail the build when readiness drops:

```bash
qready scan ./ --fail-under 70 -q --md qready.md
```

### The AI analyst (optional)

`--ai` sends the scan results (algorithms, hostnames, file paths and findings, never key material) to Claude and adds
an executive summary, a harvest-now-decrypt-later assessment and a phased 0–3 / 3–12 / 12–36 month roadmap to the
terminal, HTML and Markdown output.

```bash
ant auth login        # or: export ANTHROPIC_API_KEY=...
qready scan example.com ./src --ai --html report.html
```

The default model is `claude-opus-5-5`; override it with `--ai-model` or `QREADY_MODEL`.

## How the TLS probe works

Python's `ssl` module can't show which key-exchange group was negotiated, and most OpenSSL builds can't offer
ML-KEM yet, so `qready` builds the ClientHello itself (`src/qready/tls_probe.py`). It generates a real ML-KEM-768
encapsulation key and X25519 key share, sends them the way Chrome and Firefox do, and reads the server's
ServerHello. TLS 1.3 encrypts everything after that point, so the probe stops there. It does exactly what a browser
does at the start of a connection.

## Limitations

* Code scanning is pattern matching: it shows where to look, not a proof that a code path runs. Comment lines are ignored.
* STARTTLS services (SMTP on 25/587, IMAP on 143 …) aren't probed yet; use the implicit-TLS ports.
* Encrypted private keys are listed but their algorithm can't be read without the passphrase.
* A score is a prioritisation aid, not a compliance certification.

## Responsible use

Only scan systems you own or have permission to assess. `qready` performs standard, non-intrusive handshakes and
never attempts authentication or exploitation, but port discovery (`--discover`) still counts as scanning to many
network owners.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

The test suite starts local TLS (real OpenSSL, including an ML-KEM-capable server when Python is built against
OpenSSL 3.5+) and SSH stand-in servers, so it needs no internet access.

## License

MIT
