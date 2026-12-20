from __future__ import annotations

from pathlib import Path

import pytest

from lgr.audit import MemoryAuditSink
from lgr.container import build_engine
from lgr.engine import GuardEngine
from lgr.policy import PolicySet, load_policy

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def policies() -> PolicySet:
    return load_policy(ROOT / "policies" / "default.yaml")


@pytest.fixture
def audit() -> MemoryAuditSink:
    return MemoryAuditSink()


@pytest.fixture
def engine(policies: PolicySet, audit: MemoryAuditSink) -> GuardEngine:
    return build_engine(policies, audit=audit)


def fake_key(kind: str) -> str:
    """Credential-*shaped* strings assembled at runtime; never stored as literals in the repo."""
    filler = "Zq7Lm2Xv9Rt4Wn8Ky3Hb6Pd1Fs5Gc0Jx"
    return {
        "anthropic": "sk-" + "ant-" + "api03-" + filler,
        "aws": "AK" + "IA" + "EXAMPLE7QZ3M9TQ2",
        "github": "gh" + "p_" + filler + "abcd",
        "stripe": "sk" + "_live_" + filler[:24],
    }[kind]
