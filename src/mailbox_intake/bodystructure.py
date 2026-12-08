"""Bounded RFC 3501 S-expression parser for IMAP BODYSTRUCTURE responses."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from mailbox_intake.errors import MailboxError

MAX_DEPTH = 8
MAX_PARTS = 50
MAX_INPUT_BYTES = 262_144
MAX_LITERAL_BYTES = 65_536
MAX_TOKENS = 10_000
_MAX_INT_DIGITS = 20

_WHITESPACE = frozenset(b" \t\r\n")
_DELIMITERS = frozenset(b' \t\r\n()"{}')


@dataclass(frozen=True)
class BodyPart:
    """A single MIME part or multipart container parsed from BODYSTRUCTURE."""

    section: str
    media_type: str
    media_subtype: str
    params: dict[str, str]
    encoding: str | None
    size: int
    disposition: str | None = None
    children: tuple[BodyPart, ...] = ()

    @property
    def content_type(self) -> str:
        """Return lowercase 'type/subtype' string."""
        return f"{self.media_type}/{self.media_subtype}"

    @property
    def is_multipart(self) -> bool:
        """Return True if this part is a multipart container."""
        return self.media_type == "multipart"

    @property
    def charset(self) -> str | None:
        """Return lowercase charset parameter if present."""
        value = self.params.get("charset")
        return value.lower() if value is not None else None

    def iter_leaves(self) -> Iterator[BodyPart]:
        """Yield all non-multipart leaf parts in depth-first order."""
        if not self.is_multipart:
            yield self
            return
        for child in self.children:
            yield from child.iter_leaves()


@dataclass(frozen=True)
class BodySelection:
    """Result of selecting safe text/plain parts from a parsed BODYSTRUCTURE."""

    text_plain_parts: tuple[BodyPart, ...]
    images_skipped_pre_approval: int
    other_parts_skipped: int
    total_parts: int


type SExprAtom = str | int | None
type SExpr = list["SExpr | SExprAtom"]


def _decode_bytes(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _parse_uint(raw: bytes) -> int:
    if len(raw) > _MAX_INT_DIGITS:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    try:
        return int(raw)
    except ValueError as exc:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE") from exc


def _to_bounded_bytes(raw: bytes | str) -> bytes:
    if isinstance(raw, str):
        if not raw or len(raw) > MAX_INPUT_BYTES:
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        data = raw.encode("utf-8")
    elif isinstance(raw, bytes):
        data = raw
    else:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")

    if not data or len(data) > MAX_INPUT_BYTES:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    return data


def _read_quoted(data: bytes, pos: int) -> tuple[str, int]:
    pos += 1
    buf = bytearray()
    n = len(data)
    while pos < n:
        c = data[pos]
        if c == ord("\\"):
            pos += 1
            if pos >= n:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            buf.append(data[pos])
            pos += 1
            continue
        if c == ord('"'):
            return _decode_bytes(bytes(buf)), pos + 1
        if c in (10, 13):
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        buf.append(c)
        pos += 1
    raise MailboxError("ERR_BODYSTRUCTURE_PARSE")


def _read_literal(data: bytes, pos: int) -> tuple[str, int]:
    end_brace = data.find(b"}", pos + 1)
    if end_brace == -1:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    length_bytes = data[pos + 1 : end_brace].removesuffix(b"+")
    if not length_bytes or not length_bytes.isdigit():
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    lit_len = _parse_uint(length_bytes)
    if lit_len > MAX_LITERAL_BYTES:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    pos = end_brace + 1
    if data[pos : pos + 2] == b"\r\n":
        pos += 2
    elif data[pos : pos + 1] == b"\n":
        pos += 1
    else:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    if pos + lit_len > len(data):
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    return _decode_bytes(data[pos : pos + lit_len]), pos + lit_len


def _tokenize_and_build(data: bytes, *, max_sexpr_depth: int, max_tokens: int) -> SExpr:
    """Iteratively tokenize and build an S-expression list from bytes."""
    n, pos, tokens = len(data), 0, 0
    stack: list[list[object]] = []
    root: list[object] | None = None

    while pos < n:
        ch = data[pos]
        if ch in _WHITESPACE:
            pos += 1
            continue
        tokens += 1
        if tokens > max_tokens:
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        if ch == ord("("):
            if len(stack) >= max_sexpr_depth:
                raise MailboxError("ERR_BODYSTRUCTURE_DEPTH")
            if root is not None and not stack:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            stack.append([])
            pos += 1
            continue
        if ch == ord(")"):
            if not stack:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            completed = stack.pop()
            if stack:
                stack[-1].append(completed)
            else:
                root = completed
            pos += 1
            continue
        if not stack:
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        if ch == ord('"'):
            val, pos = _read_quoted(data, pos)
        elif ch == ord("{"):
            val, pos = _read_literal(data, pos)
        else:
            start = pos
            while pos < n and data[pos] not in _DELIMITERS:
                if data[pos] < 0x20 or data[pos] == 0x7F:
                    raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
                pos += 1
            atom = data[start:pos]
            if not atom:
                raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
            val = (
                _parse_uint(atom)
                if atom.isdigit()
                else (None if atom.upper() == b"NIL" else _decode_bytes(atom))
            )
        stack[-1].append(val)

    if stack or root is None:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    return root  # type: ignore[return-value]


def parse_sexpr(
    raw: bytes | str,
    *,
    max_sexpr_depth: int = MAX_DEPTH * 4 + 16,
    max_tokens: int = MAX_TOKENS,
) -> SExpr:
    """Parse a single bounded RFC 3501 S-expression without regex or recursion."""
    data = _to_bounded_bytes(raw)
    return _tokenize_and_build(data, max_sexpr_depth=max_sexpr_depth, max_tokens=max_tokens)


def _strip_bodystructure_prefix(data: bytes) -> bytes:
    stripped = data.lstrip()
    upper = stripped.upper()
    for prefix in (b"BODYSTRUCTURE", b"BODY"):
        if upper.startswith(prefix):
            rest = stripped[len(prefix) :]
            if rest[:1] in b" \t\r\n(":
                return rest.lstrip()
    return stripped


def _parse_params(raw_params: object) -> dict[str, str]:
    if raw_params is None:
        return {}
    if not isinstance(raw_params, list) or len(raw_params) % 2 != 0:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    params: dict[str, str] = {}
    for i in range(0, len(raw_params), 2):
        key = raw_params[i]
        val = raw_params[i + 1]
        if not isinstance(key, str) or not isinstance(val, str):
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        params[key.lower()] = val
    return params


def _parse_disposition(raw_disp: object) -> str | None:
    if raw_disp is None:
        return None
    if isinstance(raw_disp, list) and raw_disp and isinstance(raw_disp[0], str):
        return raw_disp[0].lower()
    raise MailboxError("ERR_BODYSTRUCTURE_PARSE")


def _child_section(parent_section: str, index: int) -> str:
    return f"{parent_section}.{index}" if parent_section else str(index)


def _build_body_part(
    node: object,
    *,
    section: str,
    depth: int,
    max_depth: int,
    max_parts: int,
    part_counter: list[int],
) -> BodyPart:
    if depth > max_depth:
        raise MailboxError("ERR_BODYSTRUCTURE_DEPTH")
    if not isinstance(node, list) or not node:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")

    part_counter[0] += 1
    if part_counter[0] > max_parts:
        raise MailboxError("ERR_BODYSTRUCTURE_PARTS")

    # Multipart: first element is a list (first child body part)
    if isinstance(node[0], list):
        children: list[BodyPart] = []
        idx = 0
        while idx < len(node) and isinstance(node[idx], list):
            child_sec = _child_section(section, idx + 1)
            children.append(
                _build_body_part(
                    node[idx],
                    section=child_sec,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_parts=max_parts,
                    part_counter=part_counter,
                )
            )
            idx += 1
        if not children or idx >= len(node) or not isinstance(node[idx], str):
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        subtype = node[idx].lower()
        params = _parse_params(node[idx + 1]) if idx + 1 < len(node) else {}
        disposition = _parse_disposition(node[idx + 2]) if idx + 2 < len(node) else None
        return BodyPart(
            section=section,
            media_type="multipart",
            media_subtype=subtype,
            params=params,
            encoding=None,
            size=0,
            disposition=disposition,
            children=tuple(children),
        )

    # Single-part: (media_type, media_subtype, params, id, desc, encoding, size, ...)
    if len(node) < 7:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    raw_type, raw_subtype, raw_params, _id, _desc, raw_enc, raw_size = node[:7]
    if not isinstance(raw_type, str) or not isinstance(raw_subtype, str):
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    if raw_enc is not None and not isinstance(raw_enc, str):
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
    if not isinstance(raw_size, int) or raw_size < 0:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")

    media_type = raw_type.lower()
    media_subtype = raw_subtype.lower()
    params = _parse_params(raw_params)
    encoding = raw_enc.lower() if raw_enc is not None else None
    leaf_section = section if section else "1"

    children_tuple: tuple[BodyPart, ...] = ()
    ext_start = 7
    if media_type == "text":
        ext_start = 8  # index 7 is line count
    elif media_type == "message" and media_subtype == "rfc822":
        if len(node) < 10:
            raise MailboxError("ERR_BODYSTRUCTURE_PARSE")
        embedded_body = node[8]
        embedded_sec = (
            f"{leaf_section}.1"
            if not isinstance(embedded_body, list)
            or not embedded_body
            or not isinstance(embedded_body[0], list)
            else leaf_section
        )
        embedded_part = _build_body_part(
            embedded_body,
            section=embedded_sec,
            depth=depth + 1,
            max_depth=max_depth,
            max_parts=max_parts,
            part_counter=part_counter,
        )
        children_tuple = (embedded_part,)
        ext_start = 10  # 7=envelope, 8=body, 9=lines

    disposition: str | None = None
    if len(node) > ext_start + 1:
        disposition = _parse_disposition(node[ext_start + 1])

    return BodyPart(
        section=leaf_section,
        media_type=media_type,
        media_subtype=media_subtype,
        params=params,
        encoding=encoding,
        size=raw_size,
        disposition=disposition,
        children=children_tuple,
    )


def parse_bodystructure(
    raw: bytes | str,
    *,
    max_depth: int = MAX_DEPTH,
    max_parts: int = MAX_PARTS,
) -> BodyPart:
    """Parse an IMAP BODYSTRUCTURE response into a bounded BodyPart tree."""
    if max_depth < 1 or max_parts < 1:
        raise MailboxError("ERR_BODYSTRUCTURE_PARSE")

    data = _strip_bodystructure_prefix(_to_bounded_bytes(raw))
    sexpr = parse_sexpr(data, max_sexpr_depth=max_depth * 4 + 16)
    return _build_body_part(
        sexpr,
        section="",
        depth=1,
        max_depth=max_depth,
        max_parts=max_parts,
        part_counter=[0],
    )


def select_text_plain_parts(
    root: BodyPart,
    *,
    include_attachments: bool = False,
) -> BodySelection:
    """Select text/plain parts and count skipped images and other non-text parts."""
    text_plain: list[BodyPart] = []
    images_skipped = 0
    other_skipped = 0
    total_parts = 0

    for leaf in root.iter_leaves():
        total_parts += 1
        if leaf.content_type == "text/plain" and (
            include_attachments or leaf.disposition != "attachment"
        ):
            text_plain.append(leaf)
        elif leaf.media_type == "image":
            images_skipped += 1
        else:
            other_skipped += 1

    return BodySelection(
        text_plain_parts=tuple(text_plain),
        images_skipped_pre_approval=images_skipped,
        other_parts_skipped=other_skipped,
        total_parts=total_parts,
    )
