"""Audit log of guard decisions.

Records *what was decided and why*, never the scanned text itself: a SHA-256 of the text,
detector names, scores, labels and span offsets. Matched substrings (which may be PII or a
leaked secret) are stripped before writing.
"""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from lgr.domain import Decision


def audit_record(decision: Decision, *, text_sha256: str, extra: Mapping[str, Any]) -> dict[str, Any]:
    hits = []
    for h in decision.hits:
        hits.append({
            "detector": h.detector, "action": h.action.value, "score": h.score, "threshold": h.threshold,
            "labels": h.labels, "reason": h.reason,
            "spans": [{"start": s.start, "end": s.end, "label": s.label} for s in h.spans],
        })
    return {
        "ts": time.time(), "decision_id": decision.decision_id, "app_id": decision.app_id,
        "direction": decision.direction.value, "action": decision.action.value,
        "latency_ms": round(decision.latency_ms, 3), "budget_exceeded": decision.budget_exceeded,
        "judge_invoked": decision.judge_invoked, "skipped": decision.skipped,
        "text_sha256": text_sha256, "hits": hits, **dict(extra),
    }


class MemoryAuditSink:
    def __init__(self, max_records: int = 5000) -> None:
        self._buf: deque[dict[str, Any]] = deque(maxlen=max_records)
        self._lock = threading.Lock()

    def record(self, decision: Decision, *, text_sha256: str, extra: Mapping[str, Any]) -> None:
        rec = audit_record(decision, text_sha256=text_sha256, extra=extra)
        with self._lock:
            self._buf.append(rec)

    def recent(self, limit: int) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._buf)[-limit:][::-1]


class JsonlAuditSink(MemoryAuditSink):
    """Appends one JSON object per decision to a file (ship it with your log pipeline)."""

    def __init__(self, path: str | Path, max_records: int = 5000) -> None:
        super().__init__(max_records)
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, decision: Decision, *, text_sha256: str, extra: Mapping[str, Any]) -> None:
        rec = audit_record(decision, text_sha256=text_sha256, extra=extra)
        line = json.dumps(rec, separators=(",", ":"))
        with self._lock:
            self._buf.append(rec)
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
