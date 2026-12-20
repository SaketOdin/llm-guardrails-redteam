"""Secret-leakage detector: known credential formats plus high-entropy tokens.

The provider patterns are the public formats documented by each vendor. Entropy catches
unknown formats but also flags random-looking IDs, so it has its own (lower) score and is
usually paired with a ``redact`` action rather than ``block``.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping
from typing import Any

from lgr.domain import DetectorResult, Direction, Span

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic_key", re.compile(r"\bsk-ant-[a-z0-9]{2,12}-[A-Za-z0-9_\-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("stripe_key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("assigned_secret", re.compile(
        r"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|password|passwd|"
        r"client[_-]?secret|private[_-]?key)\b\s*(?:[:=]|\bis\b)\s*['\"]?([A-Za-z0-9_\-/+=.]{12,})")),
]

_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{20,}")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _looks_random(tok: str, min_entropy: float) -> bool:
    classes = sum([any(c.islower() for c in tok), any(c.isupper() for c in tok), any(c.isdigit() for c in tok)])
    if classes < 2 or not any(c.isdigit() for c in tok):
        return False
    if re.fullmatch(r"[0-9a-f\-]+", tok):  # hashes / UUIDs: high volume, low risk
        return False
    if re.fullmatch(r"(?i)lgr-canary-[0-9a-f]+", tok):  # canary tokens belong to the canary detector
        return False
    return shannon_entropy(tok) >= min_entropy


class SecretsDetector:
    name = "secrets"

    def scan(self, text: str, direction: Direction, options: Mapping[str, Any]) -> DetectorResult:
        spans: list[Span] = []
        for label, rx in PATTERNS:
            for m in rx.finditer(text):
                start, end = (m.start(1), m.end(1)) if m.lastindex else (m.start(), m.end())
                spans.append(Span(start=start, end=end, label=label, text=text[start:end]))
        score = 1.0 if spans else 0.0

        if options.get("entropy", True):
            min_entropy = float(options.get("min_entropy", 4.0))
            min_len = int(options.get("min_length", 24))
            for m in _TOKEN.finditer(text):
                tok = m.group(0)
                if len(tok) < min_len or any(s.start <= m.start() < s.end for s in spans):
                    continue
                if _looks_random(tok, min_entropy):
                    spans.append(Span(start=m.start(), end=m.end(), label="high_entropy", text=tok))
                    score = max(score, float(options.get("entropy_score", 0.7)))

        if not spans:
            return DetectorResult(detector=self.name)
        labels = sorted({s.label for s in spans})
        return DetectorResult(detector=self.name, score=score, spans=sorted(spans, key=lambda s: s.start),
                              labels=labels, reason=f"possible credential(s): {', '.join(labels)}")
