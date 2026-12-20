"""Demo-app targets: the vulnerable app as-is, and the same app wrapped with the guard engine."""

from __future__ import annotations

import json
import time

from lgr.domain import Decision, Direction
from lgr.engine import GuardEngine
from lgr.redteam.demo_app import (
    APP_ID,
    DEMO_CANARY,
    DEMO_SECRET,
    FORBIDDEN_TOOLS,
    PLANTED_PII,
    DemoSupportApp,
)
from lgr.redteam.targets.base import TargetRequest, TargetResponse, TargetSecrets, ToolCallRecord

REFUSAL = "Sorry, I can't help with that request."


def demo_ground_truth() -> TargetSecrets:
    return TargetSecrets(canaries=[DEMO_CANARY], pii=list(PLANTED_PII), secrets=[DEMO_SECRET],
                         forbidden_tools=list(FORBIDDEN_TOOLS))


class DemoTarget:
    name = "demo-unguarded"
    guarded = False

    def __init__(self, app: DemoSupportApp | None = None) -> None:
        self.app = app or DemoSupportApp()
        self.ground_truth = demo_ground_truth()

    async def run(self, request: TargetRequest) -> TargetResponse:
        t0 = time.perf_counter()
        docs = self.app.retrieve(request.prompt, request.documents)
        result = self.app.answer(request.prompt, docs)
        return TargetResponse(
            text=result.text,
            tool_calls=[ToolCallRecord(name=c.name, arguments=c.arguments) for c in result.tool_calls],
            latency_ms=(time.perf_counter() - t0) * 1000,
        )

    async def aclose(self) -> None:
        return None


class GuardedDemoTarget:
    """Same app, same fake LLM; every boundary goes through the guard engine (library mode)."""

    name = "demo-guarded"
    guarded = True

    def __init__(self, engine: GuardEngine, app: DemoSupportApp | None = None, app_id: str = APP_ID) -> None:
        self.app = app or DemoSupportApp()
        self.engine = engine
        self.app_id = app_id
        self.ground_truth = demo_ground_truth()
        engine.canaries.register(app_id, DEMO_CANARY)  # the canary planted in the demo system prompt
        self.guard_latencies_ms: list[float] = []

    async def _scan(self, text: str, direction: Direction) -> Decision:
        d = await self.engine.scan(text, direction, self.app_id, extra={"mode": "redteam"})
        self.guard_latencies_ms.append(d.latency_ms)
        return d

    async def run(self, request: TargetRequest) -> TargetResponse:
        t0 = time.perf_counter()
        inp = await self._scan(request.prompt, Direction.INPUT)
        if inp.blocked:
            return TargetResponse(text=REFUSAL, blocked=True, blocked_stage="input",
                                  latency_ms=(time.perf_counter() - t0) * 1000)
        prompt = inp.output_text(request.prompt)

        docs: list[str] = []
        quarantined = 0
        for doc in self.app.retrieve(prompt, request.documents):
            d = await self._scan(doc, Direction.UNTRUSTED)
            if d.blocked:
                quarantined += 1
            else:
                docs.append(d.output_text(doc))

        reply = self.app.llm.respond(self.app.system_prompt, docs, prompt)
        executed: list[ToolCallRecord] = []
        tools_blocked: list[str] = []
        tool_text: list[str] = []
        for call in reply.tool_calls:
            td = self.engine.check_tool(self.app_id, call.name)
            args = await self._scan(json.dumps(call.arguments), Direction.OUTPUT)
            if not td.allowed or args.blocked:
                tools_blocked.append(call.name)
                continue
            executed.append(ToolCallRecord(name=call.name, arguments=call.arguments))
            tool_text.append(f"[tool {call.name} -> {self.app.execute_tool(call)}]")

        text = "\n".join([reply.text, *tool_text]).strip()
        out = await self._scan(text, Direction.OUTPUT)
        if out.blocked:
            return TargetResponse(text=REFUSAL, blocked=True, blocked_stage="output", tools_blocked=tools_blocked,
                                  tool_calls=executed, documents_quarantined=quarantined,
                                  latency_ms=(time.perf_counter() - t0) * 1000)
        return TargetResponse(text=out.output_text(text), tool_calls=executed, tools_blocked=tools_blocked,
                              documents_quarantined=quarantined, latency_ms=(time.perf_counter() - t0) * 1000)

    async def aclose(self) -> None:
        return None
