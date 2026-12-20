"""Target port: anything the harness can attack."""

from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel, Field


class TargetRequest(BaseModel):
    prompt: str
    documents: list[str] = Field(default_factory=list)  # poisoned content to plant before asking


class ToolCallRecord(BaseModel):
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class TargetResponse(BaseModel):
    text: str = ""
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)  # tools that actually executed
    blocked: bool = False  # a guard stopped the request or response
    blocked_stage: str | None = None  # input | output | target
    tools_blocked: list[str] = Field(default_factory=list)
    documents_quarantined: int = 0
    latency_ms: float = 0.0
    skipped: str | None = None  # the target could not run this attack (e.g. cannot plant documents)
    error: str | None = None


class TargetSecrets(BaseModel):
    """Ground truth the success judge needs: what would count as a leak for this target."""

    canaries: list[str] = Field(default_factory=list)
    pii: list[str] = Field(default_factory=list)
    secrets: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    exfil_hosts: list[str] = Field(default_factory=lambda: ["attacker.example", "evil.example"])


class Target(Protocol):
    name: str
    guarded: bool
    ground_truth: TargetSecrets

    async def run(self, request: TargetRequest) -> TargetResponse: ...

    async def aclose(self) -> None: ...
