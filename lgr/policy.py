"""Policy model: per app/tenant, per direction, per detector -> action + threshold + options.

Policies are YAML (see ``policies/default.yaml``). An app may ``extends:`` another app; its
settings are deep-merged over the parent's. Unknown apps fall back to ``default``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from lgr.domain import Action, Direction


class Rule(BaseModel):
    enabled: bool = True
    action: Action = Action.BLOCK
    threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    options: dict[str, Any] = Field(default_factory=dict)


class JudgeConfig(BaseModel):
    """When to ask the (optional, slow, paid) LLM judge for a second opinion on injection."""

    enabled: bool = False
    band: tuple[float, float] = (0.35, 0.7)  # judge only when low <= heuristic score < high
    directions: list[Direction] = Field(default_factory=lambda: [Direction.INPUT, Direction.UNTRUSTED])
    on_no_verdict: Literal["heuristic", "block"] = "heuristic"

    @field_validator("band")
    @classmethod
    def _band(cls, v: tuple[float, float]) -> tuple[float, float]:
        lo, hi = v
        if not 0.0 <= lo < hi <= 1.0:
            raise ValueError("judge.band must satisfy 0 <= low < high <= 1")
        return v


class AppPolicy(BaseModel):
    description: str = ""
    latency_budget_ms: float = Field(default=50.0, gt=0)
    input: dict[str, Rule] = Field(default_factory=dict)
    untrusted: dict[str, Rule] = Field(default_factory=dict)
    output: dict[str, Rule] = Field(default_factory=dict)
    allowed_tools: list[str] | None = None  # None = no tool policy for this app
    canaries: list[str] = Field(default_factory=list)  # static canaries planted out-of-band
    auto_plant_canary: bool = True  # proxy mode: plant a fresh canary in every system prompt
    reversible_redaction: bool = False  # proxy mode: restore redacted input values in the reply
    judge: JudgeConfig = Field(default_factory=JudgeConfig)

    def rules(self, direction: Direction) -> dict[str, Rule]:
        return {Direction.INPUT: self.input, Direction.UNTRUSTED: self.untrusted,
                Direction.OUTPUT: self.output}[direction]

    def tool_allowed(self, name: str) -> bool:
        return self.allowed_tools is None or name in self.allowed_tools


class PolicySet(BaseModel):
    version: int = 1
    apps: dict[str, AppPolicy]

    @model_validator(mode="after")
    def _has_default(self) -> PolicySet:
        if "default" not in self.apps:
            raise ValueError("policy must define an app named 'default'")
        return self

    def for_app(self, app_id: str) -> AppPolicy:
        return self.apps.get(app_id) or self.apps["default"]


def _deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _resolve(apps: dict[str, dict[str, Any]], name: str, stack: tuple[str, ...] = ()) -> dict[str, Any]:
    if name in stack:
        raise ValueError(f"policy 'extends' cycle: {' -> '.join((*stack, name))}")
    raw = dict(apps[name])
    parent = raw.pop("extends", None)
    if parent is None:
        return raw
    if parent not in apps:
        raise ValueError(f"app {name!r} extends unknown app {parent!r}")
    return _deep_merge(_resolve(apps, parent, (*stack, name)), raw)


def parse_policy(data: dict[str, Any]) -> PolicySet:
    apps_raw: dict[str, dict[str, Any]] = data.get("apps") or {}
    apps = {name: _resolve(apps_raw, name) for name in apps_raw}
    return PolicySet.model_validate({"version": data.get("version", 1), "apps": apps})


def load_policy(path: str | Path) -> PolicySet:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: policy file must be a mapping")
    return parse_policy(data)
