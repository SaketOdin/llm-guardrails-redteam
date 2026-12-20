"""Core value types shared by detectors, the policy engine, the API and the red-team harness."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Direction(StrEnum):
    """Where a piece of text sits in the LLM call. Each direction has its own rule set."""

    INPUT = "input"  # the end user's turn
    UNTRUSTED = "untrusted"  # retrieved documents, tool outputs, web pages: data, never instructions
    OUTPUT = "output"  # what the model produced


class Action(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"  # let it through, record it
    REDACT = "redact"  # replace the offending spans, let the rest through
    BLOCK = "block"  # stop the request / response (for untrusted content: quarantine the item)

    @property
    def severity(self) -> int:
        return _SEVERITY[self]


_SEVERITY = {Action.ALLOW: 0, Action.FLAG: 1, Action.REDACT: 2, Action.BLOCK: 3}


def strongest(actions: list[Action]) -> Action:
    return max(actions, key=lambda a: a.severity, default=Action.ALLOW)


class Span(BaseModel):
    start: int
    end: int
    label: str  # e.g. "email", "credit_card", "override_instructions"
    text: str = ""

    def overlaps(self, other: Span) -> bool:
        return self.start < other.end and other.start < self.end


class DetectorResult(BaseModel):
    """What every detector returns through the ``Detector`` port.

    ``score`` is in [0, 1]. ``spans`` point into the *original* text whenever the detector can
    map them back (pattern hits on decoded/normalised views report the whole text instead).
    """

    detector: str
    score: float = 0.0
    spans: list[Span] = Field(default_factory=list)
    reason: str = ""
    labels: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def triggered(self) -> bool:
        return self.score > 0.0


class RuleHit(BaseModel):
    detector: str
    action: Action
    score: float
    threshold: float
    reason: str
    labels: list[str] = Field(default_factory=list)
    spans: list[Span] = Field(default_factory=list)


class Decision(BaseModel):
    """The policy engine's verdict for one piece of text."""

    decision_id: str
    app_id: str
    direction: Direction
    action: Action
    hits: list[RuleHit] = Field(default_factory=list)
    redacted_text: str | None = None  # set when action == redact
    latency_ms: float = 0.0
    budget_exceeded: bool = False
    judge_invoked: bool = False
    skipped: list[str] = Field(default_factory=list)  # detectors skipped (latency budget, disabled)

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK

    def output_text(self, original: str) -> str:
        return self.redacted_text if self.redacted_text is not None else original


class ToolDecision(BaseModel):
    decision_id: str
    app_id: str
    tool: str
    allowed: bool
    reason: str
