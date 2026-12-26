"""Transparent guard proxy for the Messages API (``POST /v1/messages``).

Request path:
1. user text blocks          -> ``input`` rules  (block -> 400, redact -> rewritten in place)
2. tool_result / document    -> ``untrusted`` rules (block -> content replaced, pairing kept valid)
3. system prompt             -> a fresh canary is planted (if the app's policy says so)
4. upstream call             (``Upstream`` port: Claude, or a fake in tests)
Response path:
5. text blocks               -> ``output`` rules (canary leak, secrets, PII, topics, links)
6. tool_use blocks           -> tool allowlist + ``output`` rules on the serialised arguments
7. reversible *input* redactions are restored for the client (the model never saw the values);
   output redactions are irreversible, so PII the model produces never reaches the client
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import structlog

from lgr.detectors.canary import CanaryStore
from lgr.domain import Action, Decision, Direction, strongest
from lgr.engine import GuardEngine
from lgr.guard import QUARANTINED
from lgr.llm.claude import UpstreamError
from lgr.observability import PROXY_REQUESTS
from lgr.ports import Upstream
from lgr.redaction import vault_key

log = structlog.get_logger(__name__)

OUTPUT_WITHHELD = "[response withheld by guardrails]"


@dataclass
class ProxyResult:
    status: int
    body: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)


def _error(status: int, etype: str, message: str, **extra: Any) -> ProxyResult:
    return ProxyResult(status, {"type": "error", "error": {"type": etype, "message": message, **extra}})


def _blocks(content: Any) -> list[dict[str, Any]]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    return [dict(b) for b in (content or [])]


def _tool_result_text(block: dict[str, Any]) -> str:
    c = block.get("content")
    if isinstance(c, str):
        return c
    return "\n".join(b.get("text", "") for b in (c or []) if isinstance(b, dict) and b.get("type") == "text")


class GuardedProxy:
    def __init__(self, engine: GuardEngine, upstream: Upstream) -> None:
        self.engine = engine
        self.upstream = upstream

    async def handle(self, body: dict[str, Any], app_id: str = "default", session_id: str = "") -> ProxyResult:
        policy = self.engine.policy(app_id)
        decisions: list[Decision] = []
        request = dict(body)
        messages: list[dict[str, Any]] = []

        for msg in request.get("messages") or []:
            msg = dict(msg)
            if msg.get("role") != "user":
                messages.append(msg)
                continue
            new_blocks: list[dict[str, Any]] = []
            for block in _blocks(msg.get("content")):
                btype = block.get("type")
                if btype == "text":
                    d = await self.engine.scan(block.get("text", ""), Direction.INPUT, app_id,
                                               session_id=session_id, extra={"mode": "proxy"})
                    decisions.append(d)
                    if d.blocked:
                        PROXY_REQUESTS.labels("input_blocked").inc()
                        return _error(400, "guardrail_violation", "request blocked by input policy",
                                      decision_id=d.decision_id, detectors=[h.detector for h in d.hits])
                    block["text"] = d.output_text(block.get("text", ""))
                elif btype == "tool_result":
                    d = await self.engine.scan(_tool_result_text(block), Direction.UNTRUSTED, app_id,
                                               extra={"mode": "proxy", "source": "tool_result"})
                    decisions.append(d)
                    if d.blocked:
                        block["content"] = QUARANTINED
                    elif d.redacted_text is not None:
                        block["content"] = d.redacted_text
                elif btype == "document" and (block.get("source") or {}).get("type") == "text":
                    src = dict(block["source"])
                    d = await self.engine.scan(src.get("data", ""), Direction.UNTRUSTED, app_id,
                                               extra={"mode": "proxy", "source": "document"})
                    decisions.append(d)
                    if d.blocked:
                        src["data"] = QUARANTINED
                    elif d.redacted_text is not None:
                        src["data"] = d.redacted_text
                    block["source"] = src
                new_blocks.append(block)
            msg["content"] = new_blocks
            messages.append(msg)
        request["messages"] = messages

        if policy.auto_plant_canary:
            token = self.engine.canaries.issue(app_id)
            system = request.get("system")
            if isinstance(system, list) and system:
                last = dict(system[-1])
                last["text"] = CanaryStore.plant(last.get("text", ""), token)
                request["system"] = [*system[:-1], last]
            else:
                request["system"] = CanaryStore.plant(system or "", token)

        try:
            response = await self.upstream.create_message(request)
        except UpstreamError as exc:
            PROXY_REQUESTS.labels("upstream_error").inc()
            return _error(exc.status_code, "upstream_error", exc.message)

        out_decisions: list[Decision] = []
        content: list[dict[str, Any]] = []
        removed_tool_use = False
        for block in response.get("content") or []:
            block = dict(block)
            if block.get("type") == "text":
                # No session id: output redactions are irreversible ([REDACTED:label]). Only
                # placeholders created from the *input* are restored below; scanning with the
                # session would vault the model's own PII and restore it straight back.
                d = await self.engine.scan(block.get("text", ""), Direction.OUTPUT, app_id,
                                           extra={"mode": "proxy"})
                out_decisions.append(d)
                if d.blocked:
                    content = [{"type": "text", "text": OUTPUT_WITHHELD}]
                    removed_tool_use = True
                    break
                text = d.output_text(block.get("text", ""))
                if policy.reversible_redaction and session_id:
                    text = self.engine.vault.restore(vault_key(app_id, session_id), text)
                block["text"] = text
            elif block.get("type") == "tool_use":
                tool = str(block.get("name", ""))
                td = self.engine.check_tool(app_id, tool)
                d = await self.engine.scan(json.dumps(block.get("input", {})), Direction.OUTPUT, app_id,
                                           extra={"mode": "proxy", "tool": tool})
                out_decisions.append(d)
                if not td.allowed or d.blocked:
                    removed_tool_use = True
                    why = td.reason if not td.allowed else "tool arguments violate output policy"
                    block = {"type": "text", "text": f"[tool call '{tool}' blocked by guardrails: {why}]"}
            content.append(block)

        response = dict(response)
        response["content"] = content
        if removed_tool_use and response.get("stop_reason") == "tool_use" and not any(
            b.get("type") == "tool_use" for b in content
        ):
            response["stop_reason"] = "end_turn"

        in_action = strongest([d.action for d in decisions])
        out_action = strongest([d.action for d in out_decisions])
        if removed_tool_use and out_action is Action.ALLOW:
            out_action = Action.BLOCK
        PROXY_REQUESTS.labels("output_blocked" if out_action is Action.BLOCK else "ok").inc()
        headers = {
            "x-lgr-input-action": in_action.value,
            "x-lgr-output-action": out_action.value,
            "x-lgr-decisions": ",".join(d.decision_id for d in decisions + out_decisions)[:2000],
        }
        if response.get("stop_reason"):
            headers["x-lgr-upstream-stop-reason"] = str(response["stop_reason"])
        return ProxyResult(200, response, headers)
