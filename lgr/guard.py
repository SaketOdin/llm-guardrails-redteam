"""Library mode: guard any LLM call in-process with a facade and a decorator.

    guard = Guard(engine, app_id="support-bot")

    @guard.guarded(input_arg="question", documents_arg="docs")
    async def answer(question: str, docs: list[str]) -> str:
        ...  # call your LLM

Inputs that violate a ``block`` rule raise ``GuardrailViolation``; ``redact`` rules rewrite the
argument before your function sees it; flagged untrusted documents are dropped; the return
value is scanned as output. Synchronous functions work too (judge calls then run via
``asyncio.run``, so don't decorate sync functions that are called from inside an event loop).
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar, cast

from lgr.domain import Decision, Direction
from lgr.engine import GuardEngine

F = TypeVar("F", bound=Callable[..., Any])

QUARANTINED = "[content withheld by guardrails: possible prompt injection]"


class GuardrailViolation(Exception):
    def __init__(self, decision: Decision) -> None:
        reasons = "; ".join(f"{h.detector}: {h.reason}" for h in decision.hits if h.action.value == "block")
        super().__init__(f"blocked by guardrails ({decision.direction.value}): {reasons}")
        self.decision = decision


class Guard:
    def __init__(self, engine: GuardEngine, app_id: str = "default") -> None:
        self.engine = engine
        self.app_id = app_id

    async def check(self, text: str, direction: Direction, session_id: str = "") -> str:
        d = await self.engine.scan(text, direction, self.app_id, session_id=session_id)
        if d.blocked:
            raise GuardrailViolation(d)
        return d.output_text(text)

    async def check_input(self, text: str, session_id: str = "") -> str:
        return await self.check(text, Direction.INPUT, session_id)

    async def check_output(self, text: str, session_id: str = "") -> str:
        return await self.check(text, Direction.OUTPUT, session_id)

    async def filter_untrusted(self, items: list[str]) -> list[str]:
        """Scan retrieved documents / tool outputs separately from the user turn; drop flagged ones."""
        kept: list[str] = []
        for item in items:
            d = await self.engine.scan(item, Direction.UNTRUSTED, self.app_id)
            if not d.blocked:
                kept.append(d.output_text(item))
        return kept

    def tool_allowed(self, tool: str) -> bool:
        return self.engine.check_tool(self.app_id, tool).allowed

    def guarded(self, *, input_arg: str | int = 0, documents_arg: str | None = None,
                scan_output: bool = True) -> Callable[[F], F]:
        def decorator(fn: F) -> F:
            sig = inspect.signature(fn)

            async def _before(args: tuple[Any, ...], kwargs: dict[str, Any]) -> inspect.BoundArguments:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                name = input_arg if isinstance(input_arg, str) else list(sig.parameters)[input_arg]
                value = bound.arguments.get(name)
                if isinstance(value, str):
                    bound.arguments[name] = await self.check_input(value)
                if documents_arg and isinstance(bound.arguments.get(documents_arg), list):
                    bound.arguments[documents_arg] = await self.filter_untrusted(
                        [str(x) for x in bound.arguments[documents_arg]])
                return bound

            async def _after(result: Any) -> Any:
                if scan_output and isinstance(result, str):
                    return await self.check_output(result)
                return result

            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    bound = await _before(args, kwargs)
                    result = await cast(Callable[..., Awaitable[Any]], fn)(*bound.args, **bound.kwargs)
                    return await _after(result)
                return cast(F, async_wrapper)

            import asyncio

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = asyncio.run(_before(args, kwargs))
                result = fn(*bound.args, **bound.kwargs)
                return asyncio.run(_after(result))
            return cast(F, sync_wrapper)
        return decorator
