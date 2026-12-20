"""Composition root: the only place that knows which adapter implements which port."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from lgr.audit import JsonlAuditSink, MemoryAuditSink
from lgr.config import Settings
from lgr.detectors import default_detectors
from lgr.detectors.canary import CanaryStore
from lgr.engine import GuardEngine
from lgr.llm.claude import ClaudeInjectionJudge, ClaudeUpstream
from lgr.llm.fake import EchoUpstream, KeywordJudge
from lgr.policy import PolicySet, load_policy
from lgr.ports import AuditSink, Judge, NerAdapter, Upstream
from lgr.proxy import GuardedProxy
from lgr.redaction import TokenVault

ROOT = Path(__file__).resolve().parents[1]


def resolve_path(p: str | Path) -> Path:
    path = Path(p)
    return path if path.is_absolute() or path.exists() else ROOT / path


@dataclass
class Container:
    settings: Settings
    policies: PolicySet
    engine: GuardEngine
    upstream: Upstream
    proxy: GuardedProxy


def build_engine(
    policies: PolicySet,
    *,
    judge: Judge | None = None,
    audit: AuditSink | None = None,
    ner: NerAdapter | None = None,
) -> GuardEngine:
    return GuardEngine(policies, default_detectors(ner), audit=audit or MemoryAuditSink(),
                       judge=judge, canaries=CanaryStore(), vault=TokenVault())


def build_judge(settings: Settings) -> Judge | None:
    if settings.judge_provider == "claude":
        return ClaudeInjectionJudge(settings.claude_model, settings.judge_effort, settings.judge_max_tokens,
                                    fallbacks=settings.claude_fallbacks)
    if settings.judge_provider == "keyword":
        return KeywordJudge()
    return None


def build_container(
    settings: Settings,
    *,
    policies: PolicySet | None = None,
    judge: Judge | None = None,
    upstream: Upstream | None = None,
) -> Container:
    policies = policies or load_policy(resolve_path(settings.policy_path))
    audit: AuditSink = (JsonlAuditSink(settings.audit_path, settings.audit_memory_records)
                        if settings.audit_path else MemoryAuditSink(settings.audit_memory_records))
    engine = build_engine(policies, judge=judge if judge is not None else build_judge(settings), audit=audit)
    if upstream is None:
        upstream = (ClaudeUpstream(settings.claude_model, settings.upstream_effort)
                    if settings.upstream_provider == "claude" else EchoUpstream())
    return Container(settings=settings, policies=policies, engine=engine, upstream=upstream,
                     proxy=GuardedProxy(engine, upstream))
