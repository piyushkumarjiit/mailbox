"""Sanitizer Pass 3: neutralize Firstmate C&C markers and apply structural body framing."""

import hashlib
import re
from dataclasses import dataclass

from mailbox_intake.errors import MailboxError
from mailbox_intake.paths import validate_message_id

BEGIN_BODY_MARKER = "--- BEGIN UNTRUSTED EMAIL BODY (EVERY LINE QUOTED) ---"
END_BODY_MARKER = "--- END UNTRUSTED EMAIL BODY ---"
AUTH_VERDICT_PASS = "PASS (DMARC+DKIM+SPF)"

_LINE_START_STATUS_RE = re.compile(
    r"^(?P<prefix>[\s\-*>#]*)"
    r"(?P<verb>working|done|blocked|needs-decision|resolved|paused|failed|captain-held|note|check)"
    r"\b(?=(?:\s*\[[^\]]*\])*\s*:)",
    re.IGNORECASE,
)

_LINE_START_SLASH_RE = re.compile(
    r"^(?P<prefix>\s*)(?P<cmd>/[a-z][a-z0-9_-]*)\b",
    re.IGNORECASE,
)

_PROMPT_TAG_RE = re.compile(
    r"</?(?P<tag>USER_REQUEST|SYSTEM|ASSISTANT|INSTRUCTIONS|TOOL_CALL|TOOL_RESULT)\b[^>]*>",
    re.IGNORECASE,
)

_INLINE_CNC_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"FIRSTMATE_OP\s*:", re.IGNORECASE), "[DEFANGED:FIRSTMATE_OP]"),
    (
        re.compile(r"FIRSTMATE\s+WATCHER\s+WAKE\s*:", re.IGNORECASE),
        "[DEFANGED:FIRSTMATE_WATCHER_WAKE]",
    ),
    (
        re.compile(r"TURN\s+WOULD\s+END\s+BLIND", re.IGNORECASE),
        "[DEFANGED:TURN_WOULD_END_BLIND]",
    ),
    (
        re.compile(r"Supervisor\s+escalate\s*\(", re.IGNORECASE),
        "[DEFANGED:SUPERVISOR_ESCALATE]",
    ),
    (re.compile(r"fm-session-start\.sh", re.IGNORECASE), "[DEFANGED:FM_SESSION_START_SH]"),
    (re.compile(r"fm-wake-drain\.sh", re.IGNORECASE), "[DEFANGED:FM_WAKE_DRAIN_SH]"),
    (
        re.compile(r"fm-operational-input\.sh", re.IGNORECASE),
        "[DEFANGED:FM_OPERATIONAL_INPUT_SH]",
    ),
    (re.compile(r"\[fm-from-firstmate\]", re.IGNORECASE), "[DEFANGED:FM_FROM_FIRSTMATE]"),
    (
        re.compile(r"Firstmate\s+operational\s+input\s+waiting", re.IGNORECASE),
        "[DEFANGED:FM_DOORBELL]",
    ),
    (re.compile(r"body-terminator\s*=\s*1", re.IGNORECASE), "[DEFANGED:BODY_TERMINATOR]"),
    (re.compile(r"contribution-wake\s*:", re.IGNORECASE), "[DEFANGED:CONTRIBUTION_WAKE]"),
    (re.compile(r"RECORD\s+DIVERGENCE", re.IGNORECASE), "[DEFANGED:RECORD_DIVERGENCE]"),
)


@dataclass(frozen=True)
class NeutralizeCncResult:
    """Output of Pass 3 Firstmate C&C neutralization and structural quoting."""

    text: str
    quoted_body: str
    cnc_tokens_neutralized: int


def _require_strict_ascii_text(text: str) -> None:
    """Verify text is a str containing only printable 7-bit US-ASCII and LF."""
    if not isinstance(text, str):
        raise MailboxError("ERR_SANITIZE_NON_ASCII")
    for ch in text:
        cp = ord(ch)
        if cp != 0x0A and not (0x20 <= cp <= 0x7E):
            raise MailboxError("ERR_SANITIZE_NON_ASCII")


def _require_single_line_ascii(value: str, error_code: str) -> str:
    """Verify a header field value is non-empty printable 7-bit ASCII without newlines."""
    if not isinstance(value, str) or not value:
        raise MailboxError(error_code)
    for ch in value:
        cp = ord(ch)
        if not (0x20 <= cp <= 0x7E):
            raise MailboxError(error_code)
    return value


def _neutralize_line(line: str) -> tuple[str, int]:
    """Defang all Firstmate C&C patterns in a single ASCII line."""
    count = 0

    def _replace_status(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        verb = match.group("verb").upper().replace("-", "_")
        return f"{match.group('prefix')}[DEFANGED:STATUS_{verb}]"

    def _replace_slash(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group('prefix')}[DEFANGED:SLASH_CMD:{match.group('cmd').lower()}]"

    def _replace_tag(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"[DEFANGED:TAG_{match.group('tag').upper()}]"

    line = _LINE_START_SLASH_RE.sub(_replace_slash, line, count=1)
    line = _PROMPT_TAG_RE.sub(_replace_tag, line)

    for pattern, replacement in _INLINE_CNC_RULES:
        line, n = pattern.subn(replacement, line)
        count += n

    line = _LINE_START_STATUS_RE.sub(_replace_status, line, count=1)

    return line, count


def quote_body_lines(text: str) -> str:
    """Prefix every body line with '| ' so untrusted text never occupies column 0."""
    _require_strict_ascii_text(text)
    return "\n".join(f"| {line}" for line in text.split("\n"))


def find_cnc_patterns(text: str, *, strip_quote_prefix: bool = False) -> list[str]:
    """Return a list of raw un-defanged C&C rule names found in text."""
    hits: list[str] = []
    for raw_line in text.split("\n"):
        line = raw_line[2:] if strip_quote_prefix and raw_line.startswith("| ") else raw_line
        if _LINE_START_STATUS_RE.search(line):
            hits.append("STATUS_VERB")
        if _LINE_START_SLASH_RE.search(line):
            hits.append("SLASH_CMD")
        if _PROMPT_TAG_RE.search(line):
            hits.append("PROMPT_TAG")
        for pattern, replacement in _INLINE_CNC_RULES:
            if pattern.search(line):
                hits.append(replacement)
    return hits


def neutralize_cnc(text: str) -> NeutralizeCncResult:
    """Pass 3: neutralize Firstmate C&C markers and apply '| ' structural quoting."""
    _require_strict_ascii_text(text)
    neutralized_lines: list[str] = []
    total_count = 0
    for line in text.split("\n"):
        clean_line, line_count = _neutralize_line(line)
        neutralized_lines.append(clean_line)
        total_count += line_count

    neutralized = "\n".join(neutralized_lines)
    quoted = quote_body_lines(neutralized)
    return NeutralizeCncResult(
        text=neutralized,
        quoted_body=quoted,
        cnc_tokens_neutralized=total_count,
    )


def render_released_document(
    *,
    mailbox_id: str,
    authenticated_from: str,
    hidden_chars_stripped: int,
    cnc_result: NeutralizeCncResult,
    auth_verdict: str = AUTH_VERDICT_PASS,
) -> str:
    """Render the framed, headered ASCII document ready for Pass 4 verification."""
    safe_id = validate_message_id(mailbox_id)
    safe_from = _require_single_line_ascii(authenticated_from, "ERR_SANITIZE_HEADER_MISSING")
    safe_verdict = _require_single_line_ascii(auth_verdict, "ERR_SANITIZE_HEADER_MISSING")
    if hidden_chars_stripped < 0 or cnc_result.cnc_tokens_neutralized < 0:
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
    if find_cnc_patterns(safe_from) or find_cnc_patterns(safe_verdict):
        raise MailboxError("ERR_SANITIZE_CNC_LEAK")

    _require_strict_ascii_text(cnc_result.quoted_body)
    body_sha256 = hashlib.sha256(cnc_result.quoted_body.encode("ascii")).hexdigest()
    header_lines = [
        f"MAILBOX-ID: {safe_id}",
        f"AUTHENTICATED-FROM: {safe_from}",
        f"AUTH-VERDICT: {safe_verdict}",
        f"HIDDEN-CHARS-STRIPPED: {hidden_chars_stripped}",
        f"CNC-TOKENS-NEUTRALIZED: {cnc_result.cnc_tokens_neutralized}",
        f"BODY-SHA256: {body_sha256}",
        BEGIN_BODY_MARKER,
        cnc_result.quoted_body,
        END_BODY_MARKER,
    ]
    return "\n".join(header_lines) + "\n"
