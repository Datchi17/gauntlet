#!/usr/bin/env python3
"""Opt-in AI reasoning layer for the engage tools.

Principle: the model reasons ONLY over the deterministic facts the tools already
gathered (fingerprint, endpoints, flagged sinks...) — not raw guessing. Grounding it
in facts is what keeps hallucination down (the lesson from ai/CAPACITY.md). Its output
is a **suggestion to verify**, never authoritative, and it's off by default.

Reuses ai/providers.py (ollama = on-box, api = Groq/off-box, dry-run/replay for tests).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ai"))
import providers  # noqa: E402

GROUND_RULES = (
    "You are a penetration-test reasoning assistant for an AUTHORIZED CTF / engagement.\n"
    "Reason ONLY over the FACTS below. Do NOT invent endpoints, versions, CVEs, files, or "
    "parameters that aren't in the facts. If the facts are thin, say what to gather next.\n"
    "Your answer is a SUGGESTION the operator will verify — not a conclusion.\n"
    "Be concise. Give:\n"
    "  1) the single most likely vulnerability / path,\n"
    "  2) the exact first move to test it (a command or request),\n"
    "  3) one or two backups.\n"
    "No preamble.\n"
)


def get_provider(name: str, file: str | None = None):
    return providers.get(name, file=file)


def reason(facts: str, provider) -> str:
    """One grounded call. Any provider failure degrades to a clear note (the
    deterministic output around it is unaffected)."""
    try:
        out = provider.generate(GROUND_RULES + "\n=== FACTS ===\n" + facts + "\n=== END ===\n")
        return out.strip() or "[ai returned nothing]"
    except Exception as e:                                       # noqa: BLE001
        return f"[ai unavailable: {e}]"


def section(facts: str, provider) -> str:
    return ("## 🤖 AI suggestion (grounded in the facts above — verify before trusting)\n\n"
            + reason(facts, provider) + "\n")
