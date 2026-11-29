"""Is this string a message, or just pixel noise that happens to be printable?

Raw LSB / bit-plane reads from natural images produce smooth, repetitive, "rolling" text
(AAFFFKKKKMMMM...bbbbgggghhhqqvvvv). Real payloads are language, flags, encoded blobs or
file formats. We score a string on several independent signals instead of one word list:

  * character-pair statistics against English (trained at import from a small corpus)
  * a small common-word dictionary (a bonus, never a requirement)
  * smoothness / repetition tells (gradients, runs, low variety, brace spam)
  * strict flag shape  prefix{content}
  * structured encodings (base64 / hex that decode to something meaningful)
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from dataclasses import dataclass, field

_CORPUS = """
the quick brown fox jumps over the lazy dog and then the secret message is hidden inside this picture
you found it congratulations the password is written below please keep this safe and do not share it with anyone
hello world this is a test of the hidden text that was embedded using least significant bit steganography
meet me at the old bridge at midnight bring the key and the map we will open the door together
note to self remember to delete this file after reading the flag for the challenge is inside the image
there was once a small village near the river where people would gather every evening to tell stories
what is hidden in plain sight is often the hardest thing to see because we are not looking for it
username admin password hunter2 server address port login token secret key api config
dear friend i hope this letter finds you well i am writing to tell you about the treasure we discovered
this file contains confidential information intended only for the recipient if you are not the intended recipient
"""
_WORDS = set("""the be to of and a in that have it for not on with he as you do at this but his by from they we say her
she or an will my one all would there their what so up out if about who get which go me when make can like time no just
him know take people into year your good some could them see other than then now look only come its over think also back
after use two how our work first well way even new want because any these give day most us is are was were been has had
flag ctf key secret password message hidden text file image data pass admin user login token note hello world test
congratulations found find here there where inside below above please keep safe share anyone meet midnight bridge door
treasure map letter friend dear village river story stories hardest plain sight""".split())

_ALPHA = "abcdefghijklmnopqrstuvwxyz "


def _norm(s: str) -> str:
    return re.sub(r"[^a-z ]", " ", s.lower())


_BI: dict[str, float] = {}


def _train() -> None:
    text = re.sub(r" +", " ", _norm(_CORPUS) + " " + " ".join(sorted(_WORDS)) + " ")
    pairs = Counter(zip(text, text[1:]))
    first = Counter(text[:-1])
    n = len(_ALPHA)
    for a in _ALPHA:
        for b in _ALPHA:
            _BI[a + b] = math.log((pairs[(a, b)] + 0.5) / (first[a] + 0.5 * n))


_train()
_FLOOR = math.log(0.5 / (1000 + 13.5))


@dataclass
class Score:
    value: int                       # 0..100, how likely this is meaningful content
    readable: bool                   # looks like language / a flag, not noise
    reasons: list[str] = field(default_factory=list)


def _letters_only(s: str) -> str:
    return re.sub(r" +", " ", _norm(s)).strip()


def bigram_logprob(s: str) -> float:
    t = _letters_only(s)
    if len(t) < 6:
        return -9.0
    tot = sum(_BI.get(t[i:i + 2], _FLOOR) for i in range(len(t) - 1))
    return tot / (len(t) - 1)


def smoothness(s: str) -> float:
    """Share of neighbouring characters within +-2 code points. Pixel gradients are ~0.9, language ~0.1."""
    if len(s) < 3:
        return 0.0
    near = sum(1 for a, b in zip(s, s[1:]) if abs(ord(a) - ord(b)) <= 2)
    return near / (len(s) - 1)


def repeat_ratio(s: str) -> float:
    if len(s) < 2:
        return 0.0
    return sum(1 for a, b in zip(s, s[1:]) if a == b) / (len(s) - 1)


def word_ratio(s: str) -> tuple[float, int]:
    toks = re.findall(r"[A-Za-z]{2,}", s)
    if not toks:
        return 0.0, 0
    hits = sum(1 for t in toks if t.lower() in _WORDS)
    return hits / len(toks), hits


# ---------------------------------------------------------------- flags
_FLAG = re.compile(rb"(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,11})\{([A-Za-z0-9_\-!@#$%^&*+=.,:;?/ ']{3,120})\}")
_KNOWN_PREFIX = re.compile(r"(?i)^(flag|ctf|htb|thm|picoctf|dctf|hxp|ractf|uiuctf|csaw|nahamcon|cyberhub|lactf|bsides\w*|\w{2,6}ctf)$")


def _valid_flag(prefix: bytes, inner: bytes) -> bool:
    p, i = prefix.decode(), inner.decode("latin-1")
    if len(set(p.lower())) < 2:
        return False                                   # "vvvvv{...}"
    known = bool(_KNOWN_PREFIX.match(p))
    if len(set(i)) < max(4, len(i) // 4):
        return False                                   # "AAAAAA", "bbbbbbb"
    if smoothness(i) > 0.6 and not known:
        return False                                   # rising/falling gradient
    if repeat_ratio(i) > 0.35:
        return False
    return True


class _StrictFlag:
    """Drop-in for a compiled regex: .search / .finditer only yield plausible flags."""

    def finditer(self, data: bytes):
        for m in _FLAG.finditer(data):
            if _valid_flag(m.group(1), m.group(2)):
                yield m

    def search(self, data: bytes):
        return next(self.finditer(data), None)


FLAG_RE = _StrictFlag()


# ---------------------------------------------------------------- encodings
_B64 = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_HEX = re.compile(r"^(?:[0-9a-fA-F]{2}){8,}$")


def decode_layer(s: str) -> bytes | None:
    """If s is base64/hex of something that identifies as content, return the bytes (else None)."""
    t = s.strip()
    try:
        if _HEX.match(t):
            return binascii.unhexlify(t)
        if _B64.match(t) and len(t) % 4 == 0:
            return base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None
    return None


# ---------------------------------------------------------------- main entry
def score_text(s: str, *, bits: int | None = None, depth: int = 0) -> Score:
    """Score printable text. `bits` = bit depth it was read from (>=5 bits/channel is mostly picture)."""
    n = len(s)
    reasons: list[str] = []
    if n < 6:
        return Score(0, False, ["too short"])

    if FLAG_RE.search(s.encode("latin-1", "replace")):
        return Score(95, True, ["valid flag shape"])

    uniq = len(set(s))
    sm, rep = smoothness(s), repeat_ratio(s)
    brace = sum(c in "{}[]\\()<>" for c in s) / n
    alpha = sum(c.isalpha() or c == " " for c in s) / n
    wr, wh = word_ratio(s)
    bg = bigram_logprob(s)                      # English ~ -2.4; random letters ~ -3.3; smooth junk worse still

    val = 50
    if uniq < max(5, n // 8):
        val -= 35; reasons.append("very low character variety")
    if sm > 0.55:
        val -= 35; reasons.append(f"smooth gradient ({sm:.0%} neighbouring chars within 2) - looks like pixel data")
    elif sm > 0.4:
        val -= 15
    if rep > 0.25:
        val -= 25; reasons.append("long repeated runs")
    if brace > 0.2:
        val -= 25; reasons.append("brace/bracket spam")
    if bits is not None and bits >= 5:
        val -= 30; reasons.append(f"read at {bits} bits per channel (mostly picture content)")
    if alpha > 0.8 and bg > -2.9:
        val += 20; reasons.append("English-like letter pairs")
    elif bg < -3.4 and n >= 12:
        val -= 15
    if wh >= 2 and wr >= 0.3:
        val += 30; reasons.append(f"{wh} dictionary words")
    elif wh == 1 and wr >= 0.5:
        val += 10

    # encoded layers: base64 / hex that decodes to structure
    if depth == 0:
        layer = decode_layer(s)
        if layer:
            from .detect import identify
            inner = identify(layer, 1)
            if inner and inner.kind != "text":
                return Score(90, True, [f"encoded {inner.label}"])
            if inner and inner.kind == "text" and score_text(layer.decode("latin-1"), depth=1).readable:
                return Score(85, True, ["encoded readable text"])

    val = max(0, min(100, val))
    return Score(val, val >= 55, reasons)
