"""Bounded IMAP4_SSL client for Gmail Stage 1/2 intake."""

from __future__ import annotations

import base64
import binascii
import codecs
import imaplib
import quopri
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from email.header import decode_header, make_header
from email.parser import BytesHeaderParser
from email.policy import default as email_default_policy
from typing import Any

from mailbox_intake.auth import AuthResult, authenticate_headers
from mailbox_intake.bodystructure import (
    BodyPart,
    parse_bodystructure,
    select_text_plain_parts,
)
from mailbox_intake.errors import MailboxError

DEFAULT_IMAP_HOST = "imap.gmail.com"
DEFAULT_IMAP_PORT = 993
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_HEADER_BYTES = 65_536
MAX_BODY_PART_BYTES = 65_536
MAX_BODY_SECTION_BYTES = 65_536
MAX_SUBJECT_BYTES = 256

_BODYSTRUCTURE_RE = re.compile(rb"\bBODYSTRUCTURE\b", re.IGNORECASE)
_BODY_NSTRING_RE = re.compile(rb"BODY\[[^\]]*\](?:<\d+>)?[ \t]+", re.IGNORECASE)


@dataclass(frozen=True)
class FetchedMessage:
    """Authenticated, bounded message data ready for quarantine bundling."""

    uidvalidity: int
    uid: int
    message_id: str | None
    auth: AuthResult
    subject_raw: str
    body_new_raw: str
    body_quoted_raw: str
    truncated: bool
    images_skipped_pre_approval: int


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def _extract_subject_and_id(raw_headers: bytes) -> tuple[str, str | None]:
    msg = BytesHeaderParser(policy=email_default_policy).parsebytes(raw_headers)
    raw_subject = msg.get("subject", "")
    try:
        decoded_subject = str(make_header(decode_header(str(raw_subject))))
    except Exception:
        decoded_subject = str(raw_subject)
    subject_raw, _ = _truncate_utf8(decoded_subject.strip(), MAX_SUBJECT_BYTES)

    raw_msg_id = msg.get("message-id")
    message_id = str(raw_msg_id).strip() if raw_msg_id is not None else None
    return subject_raw, (message_id or None)


def _decode_transfer(raw: bytes, encoding: str | None) -> tuple[bytes, bool]:
    truncated = len(raw) > MAX_BODY_PART_BYTES
    bounded = raw[:MAX_BODY_PART_BYTES]
    enc = (encoding or "7bit").lower()

    if enc in ("7bit", "8bit", "binary"):
        decoded = bounded
    elif enc == "base64":
        compact = re.sub(rb"\s+", b"", bounded)
        usable = compact[: (len(compact) // 4) * 4]
        try:
            decoded = base64.b64decode(usable, validate=False)
        except binascii.Error as exc:
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE") from exc
    elif enc == "quoted-printable":
        decoded = quopri.decodestring(bounded)
    else:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")

    if len(decoded) > MAX_BODY_PART_BYTES:
        return decoded[:MAX_BODY_PART_BYTES], True
    return decoded, truncated


def _decode_charset(raw: bytes, charset: str | None) -> str:
    target = charset or "utf-8"
    try:
        codecs.lookup(target)
    except LookupError:
        target = "utf-8"
    return raw.decode(target, errors="replace")


def _split_new_and_quoted(text: str) -> tuple[str, str, bool]:
    new_lines: list[str] = []
    quoted_lines: list[str] = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.lstrip().startswith(">"):
            quoted_lines.append(line)
        else:
            new_lines.append(line)
    new_text, new_trunc = _truncate_utf8("\n".join(new_lines), MAX_BODY_SECTION_BYTES)
    quoted_text, quoted_trunc = _truncate_utf8("\n".join(quoted_lines), MAX_BODY_SECTION_BYTES)
    return new_text, quoted_text, (new_trunc or quoted_trunc)


def _extract_literal_payload(data: list[Any]) -> bytes:
    chunks: list[bytes] = []
    for item in data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
            chunks.append(item[1])
    if chunks:
        return b"".join(chunks)

    for item in data:
        if not isinstance(item, bytes):
            continue
        match = _BODY_NSTRING_RE.search(item)
        if match is None:
            continue
        pos = match.end()
        if item[pos : pos + 1] == b'"':
            pos += 1
            buf = bytearray()
            n = len(item)
            while pos < n:
                ch = item[pos]
                if ch == ord("\\"):
                    pos += 1
                    if pos >= n:
                        raise MailboxError("ERR_IMAP_CONNECT")
                    buf.append(item[pos])
                    pos += 1
                    continue
                if ch == ord('"'):
                    return bytes(buf)
                buf.append(ch)
                pos += 1
            raise MailboxError("ERR_IMAP_CONNECT")
        if item[pos : pos + 3].upper() == b"NIL":
            after = item[pos + 3 : pos + 4]
            if not after or after in b" \t\r\n)":
                return b""

    raise MailboxError("ERR_IMAP_CONNECT")


def _reconstruct_fetch_bytes(data: list[Any]) -> bytes:
    parts: list[bytes] = []
    for item in data:
        if isinstance(item, tuple):
            if len(item) >= 1 and isinstance(item[0], bytes):
                parts.append(item[0])
            if len(item) >= 2 and isinstance(item[1], bytes):
                parts.append(b"\r\n" + item[1])
        elif isinstance(item, bytes):
            parts.append(item)
    return b"".join(parts)


def _extract_bodystructure_bytes(data: list[Any]) -> bytes:
    raw = _reconstruct_fetch_bytes(data)
    match = _BODYSTRUCTURE_RE.search(raw)
    if match is None:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    n = len(raw)
    pos = match.end()
    while pos < n and raw[pos] in b" \t\r\n":
        pos += 1
    if pos >= n or raw[pos] != ord("("):
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")

    start = pos
    depth = 0
    while pos < n:
        ch = raw[pos]
        if ch == ord("("):
            depth += 1
            pos += 1
        elif ch == ord(")"):
            depth -= 1
            pos += 1
            if depth == 0:
                return raw[start:pos]
        elif ch == ord('"'):
            pos += 1
            while pos < n:
                qch = raw[pos]
                if qch == ord("\\"):
                    pos += 2
                    continue
                if qch == ord('"'):
                    pos += 1
                    break
                if qch in (10, 13):
                    raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
                pos += 1
            else:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            if pos > n:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        elif ch == ord("{"):
            end_brace = raw.find(b"}", pos + 1)
            if end_brace == -1:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            length_bytes = raw[pos + 1 : end_brace].removesuffix(b"+")
            if not length_bytes or not length_bytes.isdigit():
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            lit_len = int(length_bytes)
            if lit_len > MAX_BODY_PART_BYTES:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            pos = end_brace + 1
            if raw[pos : pos + 2] == b"\r\n":
                pos += 2
            elif raw[pos : pos + 1] == b"\n":
                pos += 1
            else:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            if pos + lit_len > n:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            pos += lit_len
        else:
            pos += 1

    raise MailboxError("ERR_BODYSTRUCTURE_PARSE")


class BoundedImapClient:
    """Read-only, bounded IMAP4_SSL client using BODY.PEEK exclusively."""

    def __init__(
        self,
        host: str = DEFAULT_IMAP_HOST,
        port: int = DEFAULT_IMAP_PORT,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        *,
        ssl_context: ssl.SSLContext | None = None,
        imap_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._timeout = timeout
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._imap_factory = imap_factory or imaplib.IMAP4_SSL
        self._conn: Any = None

    def __enter__(self) -> BoundedImapClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _require_conn(self) -> Any:
        if self._conn is None:
            raise MailboxError("ERR_IMAP_CONNECT")
        return self._conn

    def _call_imap(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except TimeoutError as exc:
            raise MailboxError("ERR_IMAP_TIMEOUT") from exc
        except (imaplib.IMAP4.error, OSError, ssl.SSLError) as exc:
            raise MailboxError("ERR_IMAP_CONNECT") from exc

    @staticmethod
    def _close_conn(conn: Any) -> None:
        try:
            conn.logout()
        except Exception:
            pass

    def connect(self, username: str, password: str) -> None:
        """Open TLS IMAP connection and authenticate."""
        self.close()
        conn = self._call_imap(
            self._imap_factory,
            self._host,
            self._port,
            ssl_context=self._ssl_context,
            timeout=self._timeout,
        )
        try:
            status, _ = self._call_imap(conn.login, username, password)
            if status != "OK":
                raise MailboxError("ERR_IMAP_CONNECT")
        except Exception:
            self._close_conn(conn)
            raise
        self._conn = conn

    def close(self) -> None:
        """Logout and close the IMAP connection if open."""
        if self._conn is not None:
            try:
                self._close_conn(self._conn)
            finally:
                self._conn = None

    def select_inbox(self) -> int:
        """Select INBOX in read-only EXAMINE mode and return UIDVALIDITY."""
        conn = self._require_conn()
        status, _ = self._call_imap(conn.select, "INBOX", readonly=True)
        if status != "OK":
            raise MailboxError("ERR_IMAP_CONNECT")
        _code, vals = self._call_imap(conn.response, "UIDVALIDITY")
        if not vals or vals[0] is None:
            raise MailboxError("ERR_IMAP_CONNECT")
        try:
            uidvalidity = int(vals[0])
        except ValueError as exc:
            raise MailboxError("ERR_IMAP_CONNECT") from exc
        if uidvalidity < 0:
            raise MailboxError("ERR_IMAP_CONNECT")
        return uidvalidity

    def search_uids_since(self, min_uid: int) -> list[int]:
        """Return sorted UIDs >= min_uid in the selected mailbox."""
        conn = self._require_conn()
        floor_uid = max(1, min_uid)
        status, data = self._call_imap(conn.uid, "SEARCH", None, "UID", f"{floor_uid}:*")
        if status != "OK" or not data or not data[0]:
            if status != "OK":
                raise MailboxError("ERR_IMAP_CONNECT")
            return []
        raw_ids = data[0].split() if isinstance(data[0], bytes) else str(data[0]).split()
        uids: list[int] = []
        for token in raw_ids:
            try:
                uid = int(token)
            except ValueError as exc:
                raise MailboxError("ERR_IMAP_CONNECT") from exc
            if uid >= floor_uid:
                uids.append(uid)
        return sorted(set(uids))

    def fetch_headers(self, uid: int) -> bytes:
        """Fetch BODY.PEEK[HEADER] capped at 64 KiB."""
        conn = self._require_conn()
        query = f"(BODY.PEEK[HEADER]<0.{MAX_HEADER_BYTES + 1}>)"
        status, data = self._call_imap(conn.uid, "FETCH", str(uid), query)
        if status != "OK" or not data:
            raise MailboxError("ERR_IMAP_CONNECT")
        raw_headers = _extract_literal_payload(data)
        if len(raw_headers) > MAX_HEADER_BYTES:
            raise MailboxError("ERR_IMAP_HEADER_CAP")
        return raw_headers

    def fetch_bodystructure(self, uid: int) -> BodyPart:
        """Fetch and parse BODYSTRUCTURE with bounded S-expression parser."""
        conn = self._require_conn()
        status, data = self._call_imap(conn.uid, "FETCH", str(uid), "(BODYSTRUCTURE)")
        if status != "OK" or not data:
            raise MailboxError("ERR_IMAP_CONNECT")
        raw_bs = _extract_bodystructure_bytes(data)
        return parse_bodystructure(raw_bs)

    def fetch_text_part(self, uid: int, part: BodyPart) -> tuple[str, bool]:
        """Fetch a single text/plain part via partial BODY.PEEK and decode it."""
        conn = self._require_conn()
        query = f"(BODY.PEEK[{part.section}]<0.{MAX_BODY_PART_BYTES}>)"
        status, data = self._call_imap(conn.uid, "FETCH", str(uid), query)
        if status != "OK" or not data:
            raise MailboxError("ERR_IMAP_CONNECT")
        raw_bytes = _extract_literal_payload(data)
        decoded_bytes, truncated = _decode_transfer(raw_bytes, part.encoding)
        if part.size > MAX_BODY_PART_BYTES:
            truncated = True
        return _decode_charset(decoded_bytes, part.charset), truncated

    def fetch_authenticated_message(
        self,
        uid: int,
        uidvalidity: int,
        allowlist: frozenset[str],
    ) -> FetchedMessage:
        """Fetch headers, verify auth, parse BODYSTRUCTURE, and fetch text/plain only."""
        raw_headers = self.fetch_headers(uid)
        auth = authenticate_headers(raw_headers, allowlist)
        root = self.fetch_bodystructure(uid)
        selection = select_text_plain_parts(root)

        chunks: list[str] = []
        truncated = False
        total_chars = 0
        max_combined = MAX_BODY_SECTION_BYTES * 2
        for part in selection.text_plain_parts:
            if total_chars >= max_combined:
                truncated = True
                break
            text, part_trunc = self.fetch_text_part(uid, part)
            chunks.append(text)
            total_chars += len(text.encode("utf-8", errors="replace"))
            truncated = truncated or part_trunc

        combined = "\n".join(chunks)
        body_new_raw, body_quoted_raw, split_trunc = _split_new_and_quoted(combined)
        subject_raw, message_id = _extract_subject_and_id(raw_headers)

        return FetchedMessage(
            uidvalidity=uidvalidity,
            uid=uid,
            message_id=message_id,
            auth=auth,
            subject_raw=subject_raw,
            body_new_raw=body_new_raw,
            body_quoted_raw=body_quoted_raw,
            truncated=(truncated or split_trunc),
            images_skipped_pre_approval=selection.images_skipped_pre_approval,
        )
