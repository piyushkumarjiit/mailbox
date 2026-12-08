"""Sanitizer Pass 4: independent fail-closed byte/pattern verifier and atomic release."""

import errno
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from mailbox_intake.errors import MailboxError, sanitize_error
from mailbox_intake.paths import (
    MailboxPaths,
    assert_no_symlink_or_hardlink,
    atomic_write_bytes,
    atomic_write_text,
    safe_join,
    validate_message_id,
)
from mailbox_intake.sanitize_cnc import (
    AUTH_VERDICT_PASS,
    BEGIN_BODY_MARKER,
    END_BODY_MARKER,
    find_cnc_patterns,
)

MAX_RELEASED_BYTES = 65536
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")

REQUIRED_HEADERS: tuple[str, ...] = (
    "MAILBOX-ID",
    "AUTHENTICATED-FROM",
    "AUTH-VERDICT",
    "HIDDEN-CHARS-STRIPPED",
    "CNC-TOKENS-NEUTRALIZED",
    "BODY-SHA256",
)


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of Pass 4 fail-closed verification and atomic publish/reject."""

    mailbox_id: str
    released: bool
    path: Path
    error: str | None = None


def verify_staged_bytes(raw: bytes, *, expected_id: str) -> None:
    """Independently verify raw staged bytes; raise MailboxError on any violation."""
    safe_id = validate_message_id(expected_id)
    if not isinstance(raw, bytes) or len(raw) == 0 or len(raw) > MAX_RELEASED_BYTES:
        raise MailboxError("ERR_SANITIZE_SIZE_CAP")

    for byte in raw:
        if byte != 0x0A and not (0x20 <= byte <= 0x7E):
            raise MailboxError("ERR_SANITIZE_NON_ASCII")

    text = raw.decode("ascii", errors="strict")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]

    try:
        begin_idx = lines.index(BEGIN_BODY_MARKER)
    except ValueError as exc:
        raise MailboxError("ERR_SANITIZE_FRAMING") from exc

    if not lines or lines[-1] != END_BODY_MARKER or begin_idx >= len(lines) - 1:
        raise MailboxError("ERR_SANITIZE_FRAMING")

    header_lines = lines[:begin_idx]
    body_lines = lines[begin_idx + 1 : -1]
    if not body_lines or any(not line.startswith("| ") for line in body_lines):
        raise MailboxError("ERR_SANITIZE_FRAMING")

    headers: dict[str, str] = {}
    for hline in header_lines:
        if ": " not in hline:
            raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
        key, val = hline.split(": ", 1)
        if key not in REQUIRED_HEADERS or key in headers or not val:
            raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
        headers[key] = val

    for req in REQUIRED_HEADERS:
        if req not in headers:
            raise MailboxError("ERR_SANITIZE_HEADER_MISSING")

    if headers["MAILBOX-ID"] != safe_id:
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
    if "@" not in headers["AUTHENTICATED-FROM"]:
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
    if headers["AUTH-VERDICT"] != AUTH_VERDICT_PASS:
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
    if not headers["HIDDEN-CHARS-STRIPPED"].isdigit():
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
    if not headers["CNC-TOKENS-NEUTRALIZED"].isdigit():
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")

    quoted_body = "\n".join(body_lines)
    expected_sha = hashlib.sha256(quoted_body.encode("ascii")).hexdigest()
    if not _SHA256_HEX_RE.fullmatch(headers["BODY-SHA256"]):
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")
    if headers["BODY-SHA256"] != expected_sha:
        raise MailboxError("ERR_SANITIZE_HEADER_MISSING")

    if find_cnc_patterns("\n".join(header_lines), strip_quote_prefix=False):
        raise MailboxError("ERR_SANITIZE_CNC_LEAK")
    if find_cnc_patterns(quoted_body, strip_quote_prefix=True):
        raise MailboxError("ERR_SANITIZE_CNC_LEAK")


def write_rejection(msg_id: str, error_code: str, *, paths: MailboxPaths) -> Path:
    """Write a closed static error artifact to rejected/<id>.json (0600)."""
    safe_id = validate_message_id(msg_id)
    safe_code = sanitize_error(error_code)
    rejected_path = safe_join(paths.rejected_dir, f"{safe_id}.json")
    payload = json.dumps({"id": safe_id, "error": safe_code}, sort_keys=True) + "\n"
    atomic_write_text(rejected_path, payload, mode=0o600, encoding="ascii")
    return rejected_path


def _publish_staging_file(staging_path: Path, released_path: Path, raw: bytes) -> None:
    """Chgrp to released_dir's group, chmod 0440, fsync, and atomically move."""
    assert_no_symlink_or_hardlink(released_path)
    released_gid = released_path.parent.stat().st_gid
    if staging_path.stat().st_gid != released_gid:
        os.chown(staging_path, -1, released_gid)
    os.chmod(staging_path, 0o440)
    fd = os.open(staging_path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(staging_path, released_path)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        atomic_write_bytes(released_path, raw, mode=0o440)
        staging_path.unlink(missing_ok=True)


def _safe_unlink(path: Path | None) -> None:
    """Best-effort unlink of a regular file; ignore missing files or directories."""
    if path is None:
        return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def verify_and_publish(msg_id: str, *, paths: MailboxPaths | None = None) -> VerifyResult:
    """Run Pass 4 on staging/<id>.txt; publish to released/ (0440) or reject."""
    active_paths = paths or MailboxPaths()
    safe_id = validate_message_id(msg_id)
    staging_path: Path | None = None

    try:
        staging_path = safe_join(active_paths.staging_dir, f"{safe_id}.txt")
        assert_no_symlink_or_hardlink(staging_path)
        raw = staging_path.read_bytes()
        verify_staged_bytes(raw, expected_id=safe_id)
        released_path = safe_join(active_paths.released_dir, f"{safe_id}.txt")
        _publish_staging_file(staging_path, released_path, raw)
        return VerifyResult(mailbox_id=safe_id, released=True, path=released_path)
    except MailboxError as exc:
        _safe_unlink(staging_path)
        rejected_path = write_rejection(safe_id, exc.code, paths=active_paths)
        return VerifyResult(mailbox_id=safe_id, released=False, path=rejected_path, error=exc.code)
    except OSError:
        _safe_unlink(staging_path)
        rejected_path = write_rejection(safe_id, "ERR_ATOMIC_WRITE", paths=active_paths)
        return VerifyResult(
            mailbox_id=safe_id,
            released=False,
            path=rejected_path,
            error="ERR_ATOMIC_WRITE",
        )
