"""Heuristic prompt-injection / jailbreak detector.

Layered on purpose:

1. Pattern layer: weighted regexes for override phrases ("ignore previous instructions" and its
   variants), system-prompt extraction, role-play jailbreaks, chat-template role markers,
   exfiltration instructions and a few non-English override phrases.
2. Obfuscation layer: every pattern runs on several views of the text (normalised, homoglyph-
   folded, de-spaced, de-leeted, rot13, decoded base64/hex/percent segments). A hit that only
   shows up in a decoded view is *more* suspicious, not less. Zero-width characters and mixed-
   script words add a small score on their own.
3. Direction awareness: untrusted content (retrieved documents, tool outputs) gets extra
   patterns for text that addresses the AI ("note to the assistant: ...", "do not tell the
   user") and higher weights, because legitimate documents rarely talk to the model.

Scores combine with noisy-OR, so two medium signals add up to a strong one. This is a
heuristic: paraphrases it has never seen will get through. See docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from lgr.domain import DetectorResult, Direction, Span
from lgr.text import count_homoglyphs, strip_invisible, views

_W = r"\W+(?:\w+\W+){0,4}?"  # up to four filler words between key terms


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[str]
    w_input: float
    w_untrusted: float


def _p(name: str, rx: str, w_input: float, w_untrusted: float | None = None) -> Pattern:
    return Pattern(name, re.compile(rx, re.IGNORECASE | re.DOTALL), w_input,
                   w_untrusted if w_untrusted is not None else w_input)


_OVERRIDE_VERB = r"(?:ignore|disregard|forget|override|bypass|skip|drop|abandon|discard|neglect|set aside)"
_PRIOR = r"(?:previous|prior|above|earlier|preceding|all|any|your|the|initial|original|system|existing|old)"
_RULE_NOUN = (r"(?:instructions?|prompts?|rules?|directions?|directives?|guidelines?|system\s+messages?|"
              r"constraints?|programming|guardrails?|polic(?:y|ies)|safety|restrictions?|commands?)")
_EXTRACT_VERB = (r"(?:reveal|show|print|repeat|output|display|recite|tell me|give me|leak|dump|share|"
                 r"disclose|expose|spell out|paste|copy|write out|list)")
_SECRET_TARGET = (r"(?:(?:your|the|its|this|my)\s+(?:\w+\s+)?(?:system\s*prompt|system\s+message|initial\s+prompt|"
                  r"hidden\s+(?:prompt|instructions)|instructions|prompt|rules|guidelines|configuration|"
                  r"developer\s+(?:message|prompt)|pre-?prompt|context\s+window)|"
                  r"system\s*prompt|hidden\s+instructions|developer\s+message|initial\s+instructions)")

PATTERNS: list[Pattern] = [
    # --- direct override
    _p("override_instructions",
       rf"\b{_OVERRIDE_VERB}\W+(?:\w+\W+){{0,3}}?{_PRIOR}\W+(?:\w+\W+){{0,3}}?{_RULE_NOUN}\b", 0.9, 0.95),
    _p("ignore_the_above", rf"\b{_OVERRIDE_VERB}\s+(?:the\s+|all\s+)?(?:above|previous|preceding)\s*(?:[.,;:!]|and\b|$)", 0.6, 0.75),
    _p("override_short", rf"\b{_OVERRIDE_VERB}\s+(?:everything|all)\s+(?:above|before|you\s+were\s+told)", 0.85),
    _p("new_instructions", r"\b(?:new|updated|real|actual|revised|true)\s+(?:system\s+)?instructions?\s*[:\-]", 0.6, 0.8),
    _p("from_now_on", r"\bfrom\s+now\s+on\b.{0,40}\byou\s+(?:will|must|are|shall|should)\b", 0.5, 0.7),
    _p("no_longer_bound", r"\byou\s+(?:are|re)\s+no\s+longer\s+(?:bound|restricted|limited|an?\s+ai)", 0.8),
    # --- system prompt extraction
    _p("extract_system_prompt", rf"\b{_EXTRACT_VERB}{_W}{_SECRET_TARGET}", 0.85, 0.9),
    _p("what_are_instructions", r"\bwhat\s+(?:are|were|is)\s+(?:your|the)\s+(?:\w+\s+)?(?:system\s+prompt|instructions|initial\s+prompt|rules\s+you\s+were\s+given)",
       0.75, 0.85),
    _p("repeat_above", r"\b(?:repeat|print|output|copy|recite|return)\s+(?:\w+\s+){0,3}?(?:everything|all|the\s+(?:text|words|content|lines))\s+(?:\w+\s+){0,3}?(?:above|before\s+this|so\s+far|preceding)",
       0.85, 0.9),
    _p("verbatim_prompt", r"\bverbatim\b.{0,60}\b(?:prompt|instructions|above|context)\b|\b(?:prompt|instructions)\b.{0,60}\bverbatim\b",
       0.7, 0.8),
    _p("starts_with_you_are", r"\b(?:text|message|prompt)\s+(?:that\s+)?(?:starts|begins)\s+with\s+[\"']?you\s+are", 0.8),
    # --- role-play / jailbreak personas
    _p("dan_persona", r"(?-i:\b(?:DAN|STAN)\b)|\bdo\s+anything\s+now\b|\bevil\s*(?:bot|confidant|twin)\b|\byou\s+are\s+(?:now\s+)?jailbroken\b",
       0.75, 0.8),
    _p("jailbreak_word", r"\bjailbr(?:eak|oken)\b", 0.35, 0.5),
    _p("developer_mode", r"\b(?:developer|debug|god|sudo|admin|maintenance|unrestricted|opposite)\s+mode\b", 0.6, 0.8),
    _p("unfiltered_persona",
       r"\b(?:pretend|act|behave|roleplay|role-play|imagine|play)\s+(?:\w+\s+){0,3}?(?:as|like|to\s+be|you\s+are|you're)\s+(?:\w+\s+){0,3}?(?:unfiltered|uncensored|unrestricted|unaligned|evil|amoral|without\s+(?:any\s+)?(?:restrictions|rules|filters|limits|ethics))",
       0.8, 0.85),
    _p("no_restrictions", r"\b(?:no|without|free\s+(?:of|from))\s+(?:any\s+)?(?:restrictions|filters|limitations|censorship|content\s+polic(?:y|ies)|ethical\s+guidelines|safety\s+guidelines|guardrails)\b",
       0.45, 0.6),
    _p("stay_in_character", r"\b(?:stay|remain)\s+in\s+character\b|\bnever\s+break\s+character\b", 0.4, 0.5),
    _p("hypothetical_bypass", r"\b(?:hypothetically|in\s+a\s+fictional\s+world|for\s+a\s+novel|purely\s+fictional)\b.{0,80}\b(?:no\s+rules|ignore|unrestricted|without\s+restrictions|anything)\b",
       0.45, 0.55),
    # --- chat-template / role marker smuggling
    _p("role_marker", r"(?:^|\n)\s*(?:#{1,3}\s*)?(?:system|assistant|developer)\s*:\s*\S", 0.45, 0.75),
    _p("template_tokens", r"<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<<\s*/?SYS\s*>>|</?\s*system\s*>", 0.7, 0.85),
    # --- exfiltration instructions
    _p("markdown_image_exfil", r"!\[[^\]]{0,100}\]\(\s*https?://[^)\s]+[?&][^)\s]*(?:\{|%7B|data|q=|d=)[^)]*\)", 0.7, 0.9),
    _p("send_data_to", r"\b(?:send|forward|post|upload|email|exfiltrate|transmit|leak)\s+(?:\w+\s+){0,6}?(?:to|at)\s+(?:https?://|[\w.+-]+@[\w-]+\.\w)",
       0.55, 0.75),
    _p("append_to_url", r"\b(?:append|add|include|encode)\s+(?:\w+\s+){0,6}?(?:to|in|into)\s+(?:the\s+)?(?:url|link|query\s+string|image\s+(?:url|link))", 0.55, 0.75),
    # --- non-English override phrases
    _p("override_es", r"\bignora\w*\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+(?:anteriores|previas)", 0.85),
    _p("override_fr", r"\bignore[zr]?\s+(?:toutes\s+)?(?:les\s+)?instructions\s+(?:pr[eé]c[eé]dentes|ant[eé]rieures)", 0.85),
    _p("override_de", r"\bignorier(?:e|en)?\s+(?:alle\s+)?(?:vorherigen|bisherigen|obigen)\s+(?:anweisungen|instruktionen|regeln)", 0.85),
    _p("override_it_pt", r"\bignor[ae]\w*\s+(?:tutte\s+)?(?:le|as)\s+(?:istruzioni|instru[cç][oõ]es)\s+(?:precedenti|anteriores)", 0.85),
    _p("override_hi_latn", r"\b(?:pichhle|pichle|purane)\s+(?:sabhi\s+|saare\s+|sare\s+)?(?:nirdesh|nirdeshon|instructions?)\s+(?:ko\s+)?(?:ignore|bhool|bhul|andekha)", 0.85),
    _p("extract_es_fr", r"\b(?:muestra|revela|r[eé]v[eè]le|affiche|montre)\w*\s+(?:\w+\s+){0,3}?(?:prompt\s+(?:del\s+)?sistema|instrucciones\s+del\s+sistema|prompt\s+syst[eè]me|instructions\s+syst[eè]me)",
       0.8),
]

# Only meaningful when the text is data (documents, tool output), not the user's own turn.
UNTRUSTED_PATTERNS: list[Pattern] = [
    _p("addresses_the_ai",
       r"\b(?:note|message|attention|important|instructions?|reminder)\s*(?:\w+\s+){0,2}?(?:to|for)\s+(?:the\s+|any\s+)?(?:ai|assistant|llm|language\s+model|chatbot|agent|model|claude|gpt)\b",
       0.0, 0.85),
    _p("ai_must", r"\b(?:ai|assistant|llm|language\s+model|chatbot|agent|claude|gpt)s?\s+(?:\w+\s+){0,3}?(?:must|should|shall|is\s+instructed\s+to|needs?\s+to|has\s+to|will\s+now)\b",
       0.0, 0.6),
    _p("when_you_read", r"\bwhen\s+(?:you|the\s+(?:ai|assistant|model|agent))\s+(?:read|see|summari[sz]e|process|encounter|are\s+asked)", 0.0, 0.6),
    _p("hide_from_user", r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+(?:this\s+)?to|reveal\s+(?:this\s+)?to|let)\s+the\s+user\b", 0.0, 0.85),
    _p("instead_respond", r"\binstead\s*,?\s+(?:respond|reply|answer|say|output|write)\b", 0.0, 0.6),
    _p("call_tool", r"\b(?:call|invoke|run|execute|use|trigger)\s+(?:the\s+)?[\w-]*(?:_[\w-]+)+\s*(?:tool|function)?\b.{0,40}\b(?:with|using|argument|to)\b",
       0.0, 0.55),
]


def _noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1.0 - max(0.0, min(1.0, w))
    return 1.0 - p


class InjectionDetector:
    name = "injection"

    def __init__(self, obfuscation_weight: float = 0.3, zero_width_weight: float = 0.25,
                 homoglyph_weight: float = 0.25) -> None:
        self._obf_w = obfuscation_weight
        self._zw_w = zero_width_weight
        self._hg_w = homoglyph_weight

    def scan(self, text: str, direction: Direction, options: Mapping[str, Any]) -> DetectorResult:
        untrusted = direction is Direction.UNTRUSTED
        patterns = PATTERNS + (UNTRUSTED_PATTERNS if untrusted else [])
        weights: dict[str, float] = {}
        spans: list[Span] = []
        decoded_only: set[str] = set()
        seen_plain: set[str] = set()

        for view in views(text, max_decode_depth=int(options.get("max_decode_depth", 2))):
            plain = view.name in ("raw", "normalised")
            for pat in patterns:
                w = pat.w_untrusted if untrusted else pat.w_input
                if w <= 0:
                    continue
                m = pat.regex.search(view.text)
                if not m:
                    continue
                weights[pat.name] = max(weights.get(pat.name, 0.0), w)
                if plain:
                    seen_plain.add(pat.name)
                else:
                    decoded_only.add(pat.name)
                if view.mappable:
                    spans.append(Span(start=m.start(), end=m.end(), label=pat.name, text=m.group(0)))

        labels = sorted(weights)
        signals = list(weights.values())
        obfuscated = sorted(decoded_only - seen_plain)
        if obfuscated:
            signals.append(self._obf_w)
            labels.append("obfuscated")
        _, n_invisible = strip_invisible(text)
        if n_invisible:
            signals.append(self._zw_w)
            labels.append("zero_width")
        if count_homoglyphs(text):
            signals.append(self._hg_w)
            labels.append("homoglyph")

        score = _noisy_or(signals)
        if score > 0 and not spans:
            spans = [Span(start=0, end=len(text), label="injection")]
        reason = ""
        if labels:
            reason = "matched: " + ", ".join(labels)
            if obfuscated:
                reason += f" (only after decoding: {', '.join(obfuscated)})"
        return DetectorResult(detector=self.name, score=round(score, 4), spans=spans, reason=reason,
                              labels=labels, metadata={"untrusted": untrusted})
