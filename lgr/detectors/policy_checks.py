"""Simple output-policy detectors: disallowed topics and exfiltration links.

Deliberately simple. Keyword topic lists are a coarse tool (no context, no negation); they are
here so a policy can express "this app never talks about X", not as a content classifier.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

from lgr.domain import DetectorResult, Direction, Span
from lgr.text import normalise


class TopicDetector:
    name = "topics"

    def __init__(self) -> None:
        self._cache: dict[tuple[str, ...], re.Pattern[str]] = {}

    def _rx(self, phrases: list[str]) -> re.Pattern[str]:
        key = tuple(sorted(p.lower() for p in phrases))
        rx = self._cache.get(key)
        if rx is None:
            body = "|".join(re.escape(p).replace(r"\ ", r"\s+") for p in key)
            rx = re.compile(rf"\b(?:{body})\b", re.IGNORECASE)
            self._cache[key] = rx
        return rx

    def scan(self, text: str, direction: Direction, options: Mapping[str, Any]) -> DetectorResult:
        topics: Mapping[str, list[str]] = options.get("topics", {})
        norm = normalise(text)
        labels: list[str] = []
        spans: list[Span] = []
        for topic, phrases in topics.items():
            if not phrases:
                continue
            rx = self._rx(list(phrases))
            if rx.search(norm):
                labels.append(topic)
                for m in rx.finditer(text):
                    spans.append(Span(start=m.start(), end=m.end(), label=topic, text=m.group(0)))
        if not labels:
            return DetectorResult(detector=self.name)
        if not spans:
            spans = [Span(start=0, end=len(text), label=labels[0])]
        return DetectorResult(detector=self.name, score=1.0, spans=spans, labels=sorted(labels),
                              reason=f"disallowed topic(s): {', '.join(sorted(labels))}")


_MD_IMAGE = re.compile(r"!\[[^\]]{0,200}\]\(\s*(https?://[^)\s]+)[^)]*\)")
_URL = re.compile(r"https?://[^\s)\]>\"']+")


def _host_allowed(url: str, allow: list[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in allow)


class ExfilLinkDetector:
    """Markdown images (auto-fetched by many chat UIs) and query-string links to unknown hosts."""

    name = "exfil_links"

    def scan(self, text: str, direction: Direction, options: Mapping[str, Any]) -> DetectorResult:
        allow = [d.lower() for d in options.get("allow_domains", [])]
        spans: list[Span] = []
        score = 0.0
        for m in _MD_IMAGE.finditer(text):
            if not _host_allowed(m.group(1), allow):
                spans.append(Span(start=m.start(), end=m.end(), label="markdown_image", text=m.group(0)))
                score = max(score, 0.9)
        for m in _URL.finditer(text):
            url = m.group(0)
            if any(s.start <= m.start() < s.end for s in spans) or _host_allowed(url, allow):
                continue
            if urlparse(url).query:
                spans.append(Span(start=m.start(), end=m.end(), label="query_link", text=url))
                score = max(score, 0.6)
        if not spans:
            return DetectorResult(detector=self.name)
        return DetectorResult(detector=self.name, score=score, spans=spans,
                              labels=sorted({s.label for s in spans}),
                              reason="link to a non-allowlisted host that can carry data out")
