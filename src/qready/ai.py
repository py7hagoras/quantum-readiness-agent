"""Optional: ask Claude to turn the scan into an executive summary and migration roadmap.

Requires ``pip install "quantum-readiness-agent[ai]"`` and Anthropic credentials
(``ant auth login`` or the ANTHROPIC_API_KEY environment variable). Only the
scan results (algorithms, hostnames, file paths, findings) are sent - never key
material, because the scanners never read it into the results.
"""

from __future__ import annotations

import json
import os

from .models import AssetResult
from .scoring import Summary, migration_plan

DEFAULT_MODEL = os.environ.get("QREADY_MODEL", "claude-opus-5-5")

SYSTEM = """You are a post-quantum cryptography migration advisor writing for a security team.
You receive the output of an automated quantum-readiness scan. Write in plain English, in Markdown:

1. **Executive summary** (4-6 sentences): overall readiness, the biggest exposure, and what to do first.
2. **Harvest-now-decrypt-later exposure**: which endpoints or code paths protect data in transit or at rest with
   quantum-vulnerable key exchange/encryption, and why that matters now.
3. **Migration roadmap** in three phases (0-3 months, 3-12 months, 12-36 months), each with concrete steps tied to the
   specific assets in the scan. Reference NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), hybrid
   X25519MLKEM768 for TLS, mlkem768x25519-sha256 for SSH, and the NIST IR 8547 2030/2035 timeline where relevant.
4. **Crypto agility**: two or three recommendations so the next migration is easier.

Only use facts present in the scan data. If something was not scanned, say so rather than guessing. Be concise."""


def build_payload(results: list[AssetResult], summary: Summary, max_assets_per_action: int = 15) -> dict:
    plan = migration_plan(results)
    return {
        "summary": summary.__dict__,
        "actions": [
            {"priority": a.priority, "title": a.title, "why": a.why, "recommendation": a.recommendation,
             "affected_count": len(a.assets), "affected_examples": a.assets[:max_assets_per_action]}
            for a in plan
        ],
        "network_endpoints": [
            {"asset": r.asset, "ok": r.ok, "error": r.error,
             "facts": {k: v for k, v in r.facts.items() if k != "certificates"},
             "certificates": [{k: c.get(k) for k in ("role", "public_key", "signature_algorithm", "not_after")}
                              for c in r.facts.get("certificates", [])]}
            for r in results if r.source in ("tls", "ssh")
        ],
    }


def ai_report(results: list[AssetResult], summary: Summary, model: str = DEFAULT_MODEL) -> str:
    try:
        import anthropic
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError('The AI report needs the Anthropic SDK: pip install "quantum-readiness-agent[ai]"') from exc

    client = anthropic.Anthropic()
    payload = build_payload(results, summary)
    response = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        thinking={"type": "adaptive"},
        output_config={"effort": "medium"},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        system=SYSTEM,
        messages=[{"role": "user", "content": "Scan results (JSON):\n\n" + json.dumps(payload, indent=1, default=str)}],
    )
    if response.stop_reason == "refusal":
        raise RuntimeError("The model declined to write the report.")
    text = "".join(b.text for b in response.content if b.type == "text").strip()
    if response.stop_reason == "max_tokens":
        text += "\n\n_(report was cut off at the token limit)_"
    return text
