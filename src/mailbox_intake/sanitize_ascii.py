"""Sanitizer Pass 2: NFKC normalization, typography folding, and strict 7-bit ASCII encoding."""

import unicodedata
from dataclasses import dataclass

from mailbox_intake.errors import MailboxError

MAX_LINE_BYTES = 1000
MAX_BODY_BYTES = 65536
_TRUNCATED_MARKER = b"\n[TRUNCATED]"

_TYPOGRAPHY_TABLE = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u2026": "...",
        "\u00a0": " ",
    }
)


@dataclass(frozen=True)
class ReencodeAsciiResult:
    """Output of Pass 2 strict 7-bit printable US-ASCII re-encoding."""

    text: str
    non_ascii_replaced: int
    truncated: bool


def _wrap_ascii_lines(text: str, max_line_bytes: int) -> str:
    """Wrap any line exceeding max_line_bytes into fixed-width chunks."""
    wrapped: list[str] = []
    for line in text.split("\n"):
        if len(line) <= max_line_bytes:
            wrapped.append(line)
        else:
            for idx in range(0, len(line), max_line_bytes):
                wrapped.append(line[idx : idx + max_line_bytes])
    return "\n".join(wrapped)


def reencode_ascii(
    text: str,
    *,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_bytes: int = MAX_BODY_BYTES,
) -> ReencodeAsciiResult:
    """Pass 2: NFKC-fold, replace non-ASCII with [U+XXXX], wrap, and cap at 64 KiB."""
    if not isinstance(text, str):
        raise MailboxError("ERR_SANITIZE_UTF8")
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise MailboxError("ERR_SANITIZE_UTF8") from exc

    normalized = unicodedata.normalize("NFKC", text).translate(_TYPOGRAPHY_TABLE)

    out: list[str] = []
    replaced = 0
    for ch in normalized:
        cp = ord(ch)
        if cp == 0x0A or 0x20 <= cp <= 0x7E:
            out.append(ch)
        else:
            out.append(f"[U+{cp:04X}]")
            replaced += 1

    ascii_text = _wrap_ascii_lines("".join(out), max_line_bytes)

    try:
        encoded = ascii_text.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise MailboxError("ERR_SANITIZE_NON_ASCII") from exc

    truncated = False
    if len(encoded) > max_bytes:
        truncated = True
        if max_bytes >= len(_TRUNCATED_MARKER):
            keep = max_bytes - len(_TRUNCATED_MARKER)
            encoded = encoded[:keep] + _TRUNCATED_MARKER
        else:
            encoded = b"[TRUNCATED]"[:max_bytes]

    return ReencodeAsciiResult(
        text=encoded.decode("ascii", errors="strict"),
        non_ascii_replaced=replaced,
        truncated=truncated,
    )
