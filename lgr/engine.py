"""Policy engine: run detectors, apply the app's rules, decide, redact, audit, measure.

Latency budget: all deterministic detectors always run (they are pure Python and typically
well under a millisecond each - skipping them would be failing open). The budget only gates the
*optional* LLM judge: it is consulted when the injection score is inside the uncertainty band
**and** there is budget left. Every decision records whether the budget was exceeded.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from collections.abc import Callable, Mapping
from typing import Any

import structlog

from lgr.detectors.canary import CanaryStore
from lgr.domain import Action, Decision, DetectorResult, Direction, RuleHit, Span, ToolDecision, strongest
from lgr.observability import (
    BUDGET_EXCEEDED,
    DECISIONS,
    DETECTOR_HITS,
    DETECTOR_LATENCY,
    JUDGE_CALLS,
    SCAN_LATENCY,
    TOOL_DECISIONS,
)
from lgr.policy import AppPolicy, PolicySet
from lgr.ports import AuditSink, Detector, Judge
from lgr.redaction import TokenVault, redact, vault_key

log = structlog.get_logger(__name__)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


class GuardEngine:
    def __init__(
        self,
        policies: PolicySet,
        detectors: Mapping[str, Detector],
        *,
        audit: AuditSink,
        judge: Judge | None = None,
        canaries: CanaryStore | None = None,
        vault: TokenVault | None = None,
        clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        self.policies = policies
        self.detectors = dict(detectors)
        self.audit = audit
        self.judge = judge
        self.canaries = canaries or CanaryStore()
        self.vault = vault or TokenVault()
        self._clock = clock

    def policy(self, app_id: str) -> AppPolicy:
        return self.policies.for_app(app_id)

    def _options(self, name: str, policy: AppPolicy, app_id: str, options: dict[str, Any]) -> dict[str, Any]:
        if name != "canary":
            return options
        merged = dict(options)
        merged["canaries"] = [*options.get("canaries", []), *policy.canaries, *self.canaries.tokens(app_id)]
        return merged

    async def _consult_judge(
        self, policy: AppPolicy, result: DetectorResult, text: str, direction: Direction
    ) -> tuple[DetectorResult, bool]:
        assert self.judge is not None
        try:
            verdict = await self.judge.classify(text, direction)
        except Exception as exc:  # the judge is advisory; never let it take the guard down
            log.warning("judge_error", error=str(exc))
            verdict = None
        if verdict is None:
            JUDGE_CALLS.labels("no_verdict").inc()
            if policy.judge.on_no_verdict == "block":
                failed_closed = result.model_copy(update={
                    "score": 1.0, "reason": result.reason + "; judge gave no verdict (fail closed)"})
                return failed_closed, True
            return result, True
        conf = max(0.0, min(1.0, verdict.confidence))
        if verdict.is_attack:
            JUDGE_CALLS.labels("attack").inc()
            score = max(result.score, 0.5 + 0.5 * conf)
        else:
            JUDGE_CALLS.labels("benign").inc()
            score = result.score * (1.0 - conf)
        return result.model_copy(update={
            "score": round(score, 4),
            "reason": f"{result.reason}; judge({self.judge.name}): {'attack' if verdict.is_attack else 'benign'} "
                      f"({conf:.2f}) - {verdict.reason}",
            "labels": [*result.labels, "judge_attack" if verdict.is_attack else "judge_benign"],
        }), True

    async def scan(
        self,
        text: str,
        direction: Direction,
        app_id: str = "default",
        *,
        session_id: str = "",
        extra: Mapping[str, Any] | None = None,
    ) -> Decision:
        t0 = self._clock()
        policy = self.policy(app_id)
        budget_s = policy.latency_budget_ms / 1000.0
        rules = policy.rules(direction)
        hits: list[RuleHit] = []
        skipped: list[str] = []
        judge_invoked = False

        for name, detector in self.detectors.items():
            rule = rules.get(name)
            if rule is None or not rule.enabled:
                continue
            d0 = self._clock()
            result = detector.scan(text, direction, self._options(name, policy, app_id, rule.options))
            DETECTOR_LATENCY.labels(name).observe(self._clock() - d0)

            if name == "injection" and policy.judge.enabled and direction in policy.judge.directions:
                lo, hi = policy.judge.band
                if lo <= result.score < hi:
                    if self.judge is None:
                        skipped.append("judge:not_configured")
                    elif self._clock() - t0 >= budget_s:
                        skipped.append("judge:latency_budget")
                    else:
                        result, judge_invoked = await self._consult_judge(policy, result, text, direction)

            if result.score > 0 and result.score >= rule.threshold:
                hits.append(RuleHit(detector=name, action=rule.action, score=result.score,
                                    threshold=rule.threshold, reason=result.reason, labels=result.labels,
                                    spans=result.spans))

        action = strongest([h.action for h in hits])
        redacted: str | None = None
        if action is Action.REDACT:
            spans: list[Span] = [s for h in hits if h.action is Action.REDACT for s in h.spans]
            use_vault = policy.reversible_redaction and bool(session_id)
            redacted = redact(text, spans, vault=self.vault if use_vault else None,
                              session_id=vault_key(app_id, session_id))

        elapsed = self._clock() - t0
        exceeded = elapsed > budget_s
        decision = Decision(
            decision_id=uuid.uuid4().hex, app_id=app_id, direction=direction, action=action, hits=hits,
            redacted_text=redacted, latency_ms=elapsed * 1000.0, budget_exceeded=exceeded,
            judge_invoked=judge_invoked, skipped=skipped,
        )
        DECISIONS.labels(app_id, direction.value, action.value).inc()
        for h in hits:
            DETECTOR_HITS.labels(h.detector, direction.value, h.action.value).inc()
        SCAN_LATENCY.labels(direction.value).observe(elapsed)
        if exceeded:
            BUDGET_EXCEEDED.labels(direction.value).inc()
        self.audit.record(decision, text_sha256=_sha256(text), extra=dict(extra or {}))
        return decision

    def scan_sync(self, text: str, direction: Direction, app_id: str = "default", **kw: Any) -> Decision:
        """Blocking helper for synchronous code (library mode). Not for use inside an event loop."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.scan(text, direction, app_id, **kw))
        raise RuntimeError("scan_sync() called inside a running event loop; await scan() instead")

    def check_tool(self, app_id: str, tool: str) -> ToolDecision:
        policy = self.policy(app_id)
        allowed = policy.tool_allowed(tool)
        reason = ("no tool policy for this app" if policy.allowed_tools is None
                  else ("tool is on the allowlist" if allowed else "tool is not on this app's allowlist"))
        TOOL_DECISIONS.labels(app_id, str(allowed).lower()).inc()
        return ToolDecision(decision_id=uuid.uuid4().hex, app_id=app_id, tool=tool, allowed=allowed, reason=reason)
