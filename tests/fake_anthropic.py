"""A stand-in for ``AsyncAnthropic`` that records requests and returns scripted responses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Block:
    type: str
    text: str = ""


@dataclass
class StopDetails:
    category: str | None = None


@dataclass
class FakeResponse:
    content: list[Block]
    stop_reason: str = "end_turn"
    stop_details: StopDetails | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"type": "message", "role": "assistant", "stop_reason": self.stop_reason,
                "content": [{"type": b.type, "text": b.text} for b in self.content], **self.extra}


class _Messages:
    def __init__(self, responses: list[FakeResponse | Exception]) -> None:
        self.calls: list[dict[str, Any]] = []
        self._responses = responses

    async def create(self, **kwargs: Any) -> FakeResponse:
        self.calls.append(kwargs)
        r = self._responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


class _Beta:
    def __init__(self, messages: _Messages) -> None:
        self.messages = messages


class FakeAnthropic:
    def __init__(self, *responses: FakeResponse | Exception) -> None:
        self.beta = _Beta(_Messages(list(responses)))

    @property
    def calls(self) -> list[dict[str, Any]]:
        return self.beta.messages.calls


def text_response(text: str, stop_reason: str = "end_turn") -> FakeResponse:
    return FakeResponse(content=[Block("thinking", ""), Block("text", text)], stop_reason=stop_reason)
