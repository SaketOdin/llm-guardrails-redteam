"""Span redaction, optionally reversible through a token vault.

Irreversible: ``alice@example.com`` -> ``[REDACTED:email]``.
Reversible:   ``alice@example.com`` -> ``[EMAIL_1]`` and the vault remembers the mapping for that
session, so the proxy can put the real value back into the model's reply. The model never sees
the value; the end user still gets a useful answer.
"""

from __future__ import annotations

import threading
import time

from lgr.domain import Span


def merge_spans(spans: list[Span]) -> list[Span]:
    out: list[Span] = []
    for s in sorted(spans, key=lambda s: (s.start, -s.end)):
        if out and s.start < out[-1].end:
            last = out[-1]
            out[-1] = Span(start=last.start, end=max(last.end, s.end), label=last.label)
        else:
            out.append(Span(start=s.start, end=s.end, label=s.label))
    return out


def vault_key(app_id: str, session_id: str) -> str:
    """Vault entry for one app's session. Clients choose session ids, so the id alone would let one
    app read the values another app stored under the same id. Empty without a session."""
    return f"{len(app_id)}:{app_id}:{session_id}" if session_id else ""


class TokenVault:
    """In-memory, TTL-bounded mapping of placeholder -> original value, per session."""

    def __init__(self, ttl_seconds: float = 3600.0, max_sessions: int = 10_000) -> None:
        self._ttl = ttl_seconds
        self._max = max_sessions
        self._data: dict[str, tuple[float, dict[str, str]]] = {}
        self._lock = threading.Lock()

    def _session(self, session_id: str) -> dict[str, str]:
        now = time.monotonic()
        entry = self._data.get(session_id)
        if entry is None or now - entry[0] > self._ttl:
            if len(self._data) >= self._max:
                oldest = min(self._data, key=lambda k: self._data[k][0])
                del self._data[oldest]
            entry = (now, {})
        self._data[session_id] = (now, entry[1])
        return entry[1]

    def token_for(self, session_id: str, label: str, value: str) -> str:
        with self._lock:
            mapping = self._session(session_id)
            for tok, val in mapping.items():
                if val == value:
                    return tok
            n = 1 + sum(1 for t in mapping if t.startswith(f"[{label.upper()}_"))
            tok = f"[{label.upper()}_{n}]"
            mapping[tok] = value
            return tok

    def restore(self, session_id: str, text: str) -> str:
        with self._lock:
            entry = self._data.get(session_id)
            mapping = dict(entry[1]) if entry else {}
        for tok, val in mapping.items():
            text = text.replace(tok, val)
        return text


def redact(text: str, spans: list[Span], *, vault: TokenVault | None = None, session_id: str = "") -> str:
    if not spans:
        return text
    parts: list[str] = []
    pos = 0
    for s in merge_spans(spans):
        parts.append(text[pos:s.start])
        original = text[s.start:s.end]
        if vault is not None and session_id:
            parts.append(vault.token_for(session_id, s.label, original))
        else:
            parts.append(f"[REDACTED:{s.label}]")
        pos = s.end
    parts.append(text[pos:])
    return "".join(parts)
