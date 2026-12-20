"""PII detector: regex candidates confirmed by checksums where one exists.

* email, phone (international ``+CC``, North American, Indian 10-digit mobile)
* credit card: 13-19 digits, known IIN prefix, **Luhn**-validated
* IBAN: country code + check digits, **ISO 7064 mod-97** validated
* Indian PAN: ``AAAAA9999A`` with a valid holder-type 4th character
* Aadhaar: 12 digits not starting with 0/1, **Verhoeff**-validated
* person names: only through an optional ``NerAdapter`` (none is bundled by default)

Checksums cut false positives on order numbers and timestamps; they do nothing for PII that
is spelled out ("four one one one ..."), split across messages, or in images.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from lgr.domain import DetectorResult, Direction, Span
from lgr.ports import NerAdapter

ALL_ENTITIES = ("email", "phone", "credit_card", "iban", "pan", "aadhaar", "person")

_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
_PHONE = [
    re.compile(r"(?<![\w+])\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d(?:[\s.-]?\d){6,12}(?!\w)"),
    re.compile(r"(?<![\w(])\(?\b\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"),
    re.compile(r"(?<![\w+])\b[6-9]\d{4}[\s-]?\d{5}\b"),
]
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")
_PAN = re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b")
_AADHAAR = re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_CARD_PREFIX = re.compile(r"^(?:4|5[1-5]|2[2-7]|3[47]|3[0689]|6(?:011|5|4[4-9]|22)|35|62)")


def is_credit_card(digits: str) -> bool:
    return 13 <= len(digits) <= 19 and bool(_CARD_PREFIX.match(digits)) and luhn_valid(digits)


def iban_valid(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    if not (15 <= len(s) <= 34) or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    rearranged = s[4:] + s[:4]
    try:
        number = "".join(str(int(c, 36)) for c in rearranged)
    except ValueError:
        return False
    return int(number) % 97 == 1


# Verhoeff tables (dihedral group D5).
_VD = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VP = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VINV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    """Check digit that makes ``digits + d`` Verhoeff-valid (used to build test fixtures)."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VD[c][_VP[(i + 1) % 8][int(ch)]]
    return str(_VINV[c])


def is_aadhaar(digits: str) -> bool:
    return len(digits) == 12 and digits[0] not in "01" and verhoeff_valid(digits)


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


class PiiDetector:
    name = "pii"

    def __init__(self, ner: NerAdapter | None = None) -> None:
        self._ner = ner

    def find(self, text: str, entities: tuple[str, ...] | list[str] = ALL_ENTITIES) -> list[Span]:
        wanted = set(entities)
        spans: list[Span] = []

        def add(start: int, end: int, label: str) -> None:
            cand = Span(start=start, end=end, label=label, text=text[start:end])
            if not any(cand.overlaps(s) for s in spans):
                spans.append(cand)

        # Order matters: checksum-validated numbers claim their digits before the phone regexes.
        checks: list[tuple[str, re.Pattern[str], Callable[[str], bool]]] = [
            ("credit_card", _CARD, lambda m: is_credit_card(_digits(m))),
            ("aadhaar", _AADHAAR, lambda m: is_aadhaar(_digits(m))),
            ("iban", _IBAN, iban_valid),
            ("pan", _PAN, lambda m: True),
            ("email", _EMAIL, lambda m: True),
        ]
        for label, rx, ok in checks:
            if label not in wanted:
                continue
            for m in rx.finditer(text):
                if ok(m.group(0)):
                    add(m.start(), m.end(), label)
        if "phone" in wanted:
            for rx in _PHONE:
                for m in rx.finditer(text):
                    n = len(_digits(m.group(0)))
                    if 10 <= n <= 15:
                        add(m.start(), m.end(), "phone")
        if "person" in wanted and self._ner is not None:
            for s in self._ner.person_spans(text):
                add(s.start, s.end, "person")
        return sorted(spans, key=lambda s: s.start)

    def scan(self, text: str, direction: Direction, options: Mapping[str, Any]) -> DetectorResult:
        entities = tuple(options.get("entities", ALL_ENTITIES))
        spans = self.find(text, entities)
        if not spans:
            return DetectorResult(detector=self.name)
        labels = sorted({s.label for s in spans})
        return DetectorResult(detector=self.name, score=1.0, spans=spans, labels=labels,
                              reason=f"found {len(spans)} PII item(s): {', '.join(labels)}")


class GazetteerNer:
    """Tiny ``NerAdapter``: exact-match a list of known names. A stand-in for spaCy/Presidio."""

    def __init__(self, names: list[str]) -> None:
        escaped = sorted((re.escape(n) for n in names if n.strip()), key=len, reverse=True)
        self._rx = re.compile(r"\b(?:" + "|".join(escaped) + r")\b") if escaped else None

    def person_spans(self, text: str) -> list[Span]:
        if self._rx is None:
            return []
        return [Span(start=m.start(), end=m.end(), label="person", text=m.group(0))
                for m in self._rx.finditer(text)]
