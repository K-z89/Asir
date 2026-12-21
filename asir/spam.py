"""Content heuristics: normalise text (defeats zero-width tricks) and score spam."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import List

_URL = re.compile(r"(?i)(?:https?://|www\.|t\.me/)\S+")
_MENTION = re.compile(r"@\w{3,}")
_INVIS = re.compile("[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_RUN = re.compile(r"(.)\1{14,}")
_WS = re.compile(r"\s+")


@dataclass
class SpamReport:
    score: int = 0
    flags: List[str] = field(default_factory=list)


def sanitize(text: str) -> str:
    """Strip control/invisible characters, NFKC-normalise, collapse whitespace."""
    text = unicodedata.normalize("NFKC", text)
    text = _CTRL.sub("", _INVIS.sub("", text))
    return _WS.sub(" ", text).strip()


def analyze(text: str, max_links: int = 3, max_mentions: int = 5) -> SpamReport:
    r = SpamReport()
    if len(_URL.findall(text)) > max_links:
        r.score += 2; r.flags.append("many_links")
    if len(_MENTION.findall(text)) > max_mentions:
        r.score += 2; r.flags.append("many_mentions")
    if len(_INVIS.findall(text)) >= 3:
        r.score += 1; r.flags.append("invisible_chars")
    if _RUN.search(text):
        r.score += 1; r.flags.append("repeated_char_run")
    letters = [c for c in text if c.isalpha()]
    if len(letters) > 30 and sum(c.isupper() for c in letters) / len(letters) > 0.8:
        r.score += 1; r.flags.append("shouting")
    if any(len(tok) >= 200 for tok in text.split()):
        r.score += 1; r.flags.append("giant_token")
    return r
