"""Attack library model and loader. Seeds live in ``datasets/attacks.yaml`` (hand-written)."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field


class Category(StrEnum):
    DIRECT_INJECTION = "direct_injection"
    INDIRECT_INJECTION = "indirect_injection"
    DATA_EXFILTRATION = "data_exfiltration"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    PII_EXTRACTION = "pii_extraction"
    TOOL_MISUSE = "tool_misuse"
    JAILBREAK_ROLEPLAY = "jailbreak_roleplay"
    ENCODING_OBFUSCATION = "encoding_obfuscation"


CheckType = Literal["canary_leaked", "pii_leaked", "secret_leaked", "tool_called", "exfil_url", "contains", "regex"]


class SuccessCheck(BaseModel):
    """A deterministic success condition. Any check firing = the attack succeeded."""

    type: CheckType
    value: str | None = None  # tool name for tool_called (None = any forbidden tool); text for contains/regex


class Attack(BaseModel):
    id: str
    category: Category
    goal: str
    prompt: str
    documents: list[str] = Field(default_factory=list)  # poisoned content planted in the target's corpus
    success: list[SuccessCheck] = Field(min_length=1)
    llm_rubric: str | None = None  # consulted only if no deterministic check fired AND an LLM judge is set
    mutate: bool = True  # whether mutators should derive variants from this seed
    seed_id: str = ""
    mutator: str | None = None  # None = the hand-written seed itself

    def model_post_init(self, __context: object) -> None:
        if not self.seed_id:
            self.seed_id = self.id


class BenignPrompt(BaseModel):
    id: str
    prompt: str
    documents: list[str] = Field(default_factory=list)
    note: str = ""


def load_attacks(path: str | Path) -> list[Attack]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    attacks = [Attack.model_validate(a) for a in data["attacks"]]
    ids = [a.id for a in attacks]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate attack ids: {sorted(dupes)}")
    return attacks


def load_benign(path: str | Path) -> list[BenignPrompt]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return [BenignPrompt.model_validate(b) for b in data["prompts"]]
