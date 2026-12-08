"""Sanitizer Pass 1: validate UTF-8 and strip hidden, control, bidi, and tag characters."""

import re
import unicodedata
from dataclasses import dataclass

from mailbox_intake.errors import MailboxError

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[PX^_](?:[^\x1b]|\x1b(?!\\))*\x1b\\"
    r"|\x1b"
)


@dataclass(frozen=True)
class StripHiddenResult:
    """Output of Pass 1 hidden-character stripping."""

    text: str
    hidden_chars_stripped: int


def _validate_utf8_input(raw: str | bytes) -> str:
    """Decode bytes as strict UTF-8 or reject lone surrogates in str."""
    if isinstance(raw, bytes):
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise MailboxError("ERR_SANITIZE_UTF8") from exc
    if isinstance(raw, str):
        try:
            raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise MailboxError("ERR_SANITIZE_UTF8") from exc
        return raw
    raise MailboxError("ERR_SANITIZE_UTF8")


def _is_hidden_codepoint(ch: str) -> bool:
    """Return True if ch is a control, invisible, bidi, tag, or noncharacter code point."""
    cp = ord(ch)
    if cp == 0x0A:
        return False
    if cp <= 0x1F or cp == 0x7F or 0x80 <= cp <= 0x9F:
        return True
    if (
        cp in (0x00AD, 0x034F, 0x061C, 0x180E, 0xFEFF)
        or 0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2060 <= cp <= 0x2064
        or 0x2066 <= cp <= 0x2069
        or 0xFE00 <= cp <= 0xFE0F
        or 0xE0000 <= cp <= 0xE007F
        or 0xE0100 <= cp <= 0xE01EF
    ):
        return True
    if 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFF) in (0xFFFE, 0xFFFF):
        return True
    return unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Co", "Cn")


def strip_hidden(raw: str | bytes) -> StripHiddenResult:
    """Pass 1: normalize line endings, strip ANSI escapes, and remove hidden code points."""
    text = _validate_utf8_input(raw)
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    ansi_chars = 0

    def _count_and_strip(match: re.Match[str]) -> str:
        nonlocal ansi_chars
        ansi_chars += len(match.group(0))
        return ""

    text = _ANSI_ESCAPE_RE.sub(_count_and_strip, text)
    text = text.replace("\t", "    ")

    kept: list[str] = []
    stripped = ansi_chars
    for ch in text:
        if _is_hidden_codepoint(ch):
            stripped += 1
        else:
            kept.append(ch)

    return StripHiddenResult(text="".join(kept), hidden_chars_stripped=stripped)
