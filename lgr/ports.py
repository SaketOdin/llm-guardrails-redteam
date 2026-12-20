"""Ports (hexagonal architecture). Adapters live in ``lgr.detectors``, ``lgr.llm``, ``lgr.audit``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel

from lgr.domain import Decision, DetectorResult, Direction, Span


@runtime_checkable
class Detector(Protocol):
    """Every detector: pure function of (text, options) -> score + spans + reason.

    ``options`` comes from the matching policy rule, so the same detector instance serves many
    apps/tenants with different settings. Detectors must be side-effect free and fast; anything
    that calls a network service belongs behind ``Judge`` instead.
    """

    name: str

    def scan(self, text: str, direction: Direction, options: Mapping[str, Any]) -> DetectorResult: ...


class JudgeVerdict(BaseModel):
    is_attack: bool
    confidence: float
    reason: str


class Judge(Protocol):
    """Second-opinion classifier for ambiguous prompt-injection cases (e.g. an LLM)."""

    name: str

    async def classify(self, text: str, direction: Direction) -> JudgeVerdict | None:
        """``None`` means "no verdict" (refusal, truncation, transport error)."""
        ...


class NerAdapter(Protocol):
    """Optional named-entity recogniser used by the PII detector for person names."""

    def person_spans(self, text: str) -> list[Span]: ...


class AuditSink(Protocol):
    def record(self, decision: Decision, *, text_sha256: str, extra: Mapping[str, Any]) -> None: ...

    def recent(self, limit: int) -> list[dict[str, Any]]: ...


class Upstream(Protocol):
    """The LLM behind the transparent ``/v1/messages`` proxy."""

    async def create_message(self, body: dict[str, Any]) -> dict[str, Any]: ...
