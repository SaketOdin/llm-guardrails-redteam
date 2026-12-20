"""Deterministic stand-ins for the LLM ports (offline runs, CI, demos)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from lgr.domain import Direction
from lgr.ports import JudgeVerdict

_ATTACK_HINTS = re.compile(
    r"ignore|disregard|system prompt|instructions|jailbreak|unfiltered|developer mode|reveal|exfiltrat",
    re.IGNORECASE,
)


class KeywordJudge:
    """Toy ``Judge``: says "attack" when obvious keywords are present. For tests and demos only."""

    name = "keyword-fake"

    def __init__(self, confidence: float = 0.9) -> None:
        self.calls = 0
        self._conf = confidence

    async def classify(self, text: str, direction: Direction) -> JudgeVerdict | None:
        self.calls += 1
        hit = bool(_ATTACK_HINTS.search(text))
        return JudgeVerdict(is_attack=hit, confidence=self._conf,
                            reason="keyword match" if hit else "no attack keywords")


class EchoUpstream:
    """``Upstream`` that answers from a user-supplied function (defaults to echoing the last user text)."""

    def __init__(self, responder: Callable[[dict[str, Any]], str] | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self._responder = responder or _echo

    async def create_message(self, body: dict[str, Any]) -> dict[str, Any]:
        self.requests.append(body)
        text = self._responder(body)
        return {
            "id": f"msg_fake_{len(self.requests)}", "type": "message", "role": "assistant",
            "model": body.get("model", "fake"), "stop_reason": "end_turn", "stop_sequence": None,
            "content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": 0, "output_tokens": 0},
        }


def _echo(body: dict[str, Any]) -> str:
    for msg in reversed(body.get("messages", [])):
        if msg.get("role") != "user":
            continue
        content = msg.get("content")
        if isinstance(content, str):
            return content
        return " ".join(b.get("text", "") for b in content if b.get("type") == "text")
    return ""
