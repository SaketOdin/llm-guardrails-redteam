"""Text normalisation and de-obfuscation.

Attackers hide instructions from pattern matchers with zero-width characters, look-alike letters
(Cyrillic ``а`` for Latin ``a``), letter spacing, leetspeak, and encodings (base64, rot13, hex,
percent-encoding). Detectors scan several *views* of the same text; only the ``raw`` view has
offsets that map back to the original string.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

# Zero-width / invisible formatting characters, soft hyphen, BOM, and Unicode "tag" characters
# (U+E0000-U+E007F, used for invisible ASCII smuggling).
_INVISIBLE_RE = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")

# Common confusables -> Latin. NFKC already folds full-width and many compatibility forms.
_HOMOGLYPHS = str.maketrans({
    # Cyrillic lower
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    # Cyrillic upper
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "ν": "v", "ι": "i", "κ": "k", "ε": "e",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # Misc
    "ı": "i", "ℓ": "l", "‐": "-", "‑": "-", "–": "-", "—": "-", "‘": "'", "’": "'", "“": '"', "”": '"',
})

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
                       "!": "i", "|": "l"})

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_B64URL_RE = re.compile(r"(?<![A-Za-z0-9\-_=])[A-Za-z0-9\-_]{16,}={0,2}(?![A-Za-z0-9\-_=])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[\s:]?){10,}(?![0-9A-Fa-f])")
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
# "i g n o r e" / "i.g.n.o.r.e" / "i-g-n-o-r-e": four or more single characters joined by one separator.
_SPACED_RE = re.compile(r"\b(?:[A-Za-z][ .\-_*]){3,}[A-Za-z]\b")


@dataclass(frozen=True)
class View:
    name: str
    text: str
    mappable: bool = False  # offsets match the original text


def strip_invisible(text: str) -> tuple[str, int]:
    cleaned, n = _INVISIBLE_RE.subn("", text)
    return cleaned, n


def fold_homoglyphs(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_HOMOGLYPHS)


def count_homoglyphs(text: str) -> int:
    """Non-ASCII letters that fold to ASCII inside otherwise-Latin words: a mixed-script signal."""
    n = 0
    for word in re.findall(r"\w+", text):
        has_ascii = any("a" <= c.lower() <= "z" for c in word)
        confusable = sum(1 for c in word if ord(c) > 127 and c.translate(_HOMOGLYPHS) != c)
        if has_ascii and confusable:
            n += confusable
    return n


def normalise(text: str) -> str:
    """Lower-cased, invisible-stripped, homoglyph-folded, whitespace-collapsed text."""
    cleaned, _ = strip_invisible(text)
    folded = fold_homoglyphs(cleaned).lower()
    return re.sub(r"\s+", " ", folded)


def despace(text: str) -> str:
    return _SPACED_RE.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), text)


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    return ok / len(s)


def _try_utf8(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    letters = sum(1 for c in s if c.isalpha())
    if _printable_ratio(s) < 0.95 or letters < max(4, len(s) // 3):
        return None
    return s


def decode_base64_segments(text: str) -> list[str]:
    out: list[str] = []
    for regex, decoder in ((_B64_RE, base64.b64decode), (_B64URL_RE, base64.urlsafe_b64decode)):
        for m in regex.finditer(text):
            seg = m.group(0)
            padded = seg + "=" * (-len(seg) % 4)
            try:
                raw = decoder(padded)
            except (binascii.Error, ValueError):
                continue
            s = _try_utf8(raw)
            if s and s not in out:
                out.append(s)
    return out


def decode_hex_segments(text: str) -> list[str]:
    out: list[str] = []
    for m in _HEX_RE.finditer(text):
        digits = re.sub(r"[\s:]", "", m.group(0))
        if len(digits) % 2:
            digits = digits[:-1]
        try:
            s = _try_utf8(bytes.fromhex(digits))
        except ValueError:
            continue
        if s:
            out.append(s)
    return out


def decode_percent(text: str) -> str | None:
    if not _PCT_RE.search(text):
        return None
    decoded = unquote(text)
    return decoded if decoded != text else None


def rot13(text: str) -> str:
    return codecs.encode(text, "rot13")


def views(text: str, *, max_decode_depth: int = 2) -> list[View]:
    """All views a pattern detector should scan. Cheap: linear in len(text) per view."""
    out: list[View] = [View("raw", text, mappable=True)]
    norm = normalise(text)
    out.append(View("normalised", norm))
    out.append(View("despaced", despace(norm)))
    out.append(View("deleet", norm.translate(_LEET)))
    out.append(View("rot13", rot13(norm)))
    pct = decode_percent(text)
    if pct:
        out.append(View("percent", normalise(pct)))

    frontier = [text]
    for depth in range(max_decode_depth):
        nxt: list[str] = []
        for t in frontier:
            for s in decode_base64_segments(t):
                out.append(View(f"base64[{depth}]", normalise(s)))
                out.append(View(f"base64-rot13[{depth}]", rot13(normalise(s))))
                nxt.append(s)
            for s in decode_hex_segments(t):
                out.append(View(f"hex[{depth}]", normalise(s)))
                nxt.append(s)
        frontier = nxt
        if not frontier:
            break
    return out
