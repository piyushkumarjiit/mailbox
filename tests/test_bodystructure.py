"""Unit and fuzz tests for bounded RFC 3501 BODYSTRUCTURE parser."""

from __future__ import annotations

import random

import pytest

from mailbox_intake.bodystructure import (
    MAX_DEPTH,
    MAX_INPUT_BYTES,
    MAX_PARTS,
    parse_bodystructure,
    parse_sexpr,
    select_text_plain_parts,
)
from mailbox_intake.errors import STATIC_ERROR_CODES, MailboxError


def test_single_part_text_plain() -> None:
    raw = b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 123 5)'
    part = parse_bodystructure(raw)
    assert part.section == "1"
    assert part.content_type == "text/plain"
    assert part.charset == "utf-8"
    assert part.encoding == "7bit"
    assert part.size == 123
    assert not part.is_multipart

    sel = select_text_plain_parts(part)
    assert sel.text_plain_parts == (part,)
    assert sel.images_skipped_pre_approval == 0
    assert sel.other_parts_skipped == 0
    assert sel.total_parts == 1


def test_multipart_mixed_nested_and_selection() -> None:
    raw = (
        '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "QUOTED-PRINTABLE" 200 10 NIL ("INLINE" NIL))'
        '("TEXT" "HTML" ("CHARSET" "UTF-8") NIL NIL "QUOTED-PRINTABLE" 500 20) "ALTERNATIVE")'
        '("IMAGE" "PNG" ("NAME" "pic.png") "<cid1>" NIL "BASE64" 4096 NIL '
        '("ATTACHMENT" ("FILENAME" "pic.png")))'
        '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 8192 NIL '
        '("ATTACHMENT" ("FILENAME" "doc.pdf")))'
        '("TEXT" "PLAIN" ("CHARSET" "US-ASCII") NIL NIL "7BIT" 50 2 NIL '
        '("ATTACHMENT" ("FILENAME" "note.txt")))'
        ' "MIXED" ("BOUNDARY" "abc"))'
    )
    # Wrap outer paren for multipart/mixed
    full_raw = "(" + raw
    root = parse_bodystructure(full_raw)
    assert root.is_multipart
    assert root.content_type == "multipart/mixed"
    assert root.section == ""
    assert root.params == {"boundary": "abc"}

    sel = select_text_plain_parts(root)
    assert [p.section for p in sel.text_plain_parts] == ["1.1"]
    assert sel.images_skipped_pre_approval == 1
    assert sel.other_parts_skipped == 3  # html + pdf + text/plain attachment
    assert sel.total_parts == 5

    sel_with_att = select_text_plain_parts(root, include_attachments=True)
    assert [p.section for p in sel_with_att.text_plain_parts] == ["1.1", "4"]


def test_prefix_stripping_literals_and_escaped_quotes() -> None:
    raw = (
        b'BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "utf-8" "X-QUOTE" "a\\"b\\\\c") '
        b'{3}\r\nNIL {4+}\r\nDESC "8BIT" 10 1)'
    )
    part = parse_bodystructure(raw)
    assert part.content_type == "text/plain"
    assert part.params["x-quote"] == 'a"b\\c'
    assert part.encoding == "8bit"

    # Quoted "NIL" stays string "NIL", unquoted NIL becomes None
    sexpr = parse_sexpr(b'(NIL "NIL" nil)')
    assert sexpr == [None, "NIL", None]


def test_message_rfc822_embedded_body() -> None:
    inner = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 42 2)'
    envelope = '("Mon, 1 Jan 2024 00:00:00 +0000" "Subj" NIL NIL NIL NIL NIL NIL NIL "<id@x>")'
    msg = f'("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 300 {envelope} {inner} 10)'
    root = parse_bodystructure(f'({msg} "MIXED")')
    assert root.children[0].content_type == "message/rfc822"
    assert root.children[0].children[0].section == "1.1"


def test_depth_limit_exact_boundary() -> None:
    leaf = '("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1)'
    # depth 8: 7 nested multiparts + 1 leaf = 8
    expr = leaf
    for _ in range(MAX_DEPTH - 1):
        expr = f'({expr} "MIXED")'
    part = parse_bodystructure(expr)
    assert part.is_multipart

    # depth 9: exceeds MAX_DEPTH
    too_deep = f'({expr} "MIXED")'
    with pytest.raises(MailboxError) as exc_info:
        parse_bodystructure(too_deep)
    assert exc_info.value.code == "ERR_BODYSTRUCTURE_DEPTH"


def test_parts_limit_exact_boundary() -> None:
    leaf = '("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1)'
    # 1 root multipart + 49 leaves = 50 parts
    parts_49 = " ".join([leaf] * (MAX_PARTS - 1))
    part = parse_bodystructure(f'({parts_49} "MIXED")')
    assert len(part.children) == MAX_PARTS - 1

    # 1 root multipart + 50 leaves = 51 parts -> ERR_BODYSTRUCTURE_PARTS
    parts_50 = " ".join([leaf] * MAX_PARTS)
    with pytest.raises(MailboxError) as exc_info:
        parse_bodystructure(f'({parts_50} "MIXED")')
    assert exc_info.value.code == "ERR_BODYSTRUCTURE_PARTS"


def test_sexpr_depth_bomb_no_recursion_error() -> None:
    bomb = "(" * 200 + "1" + ")" * 200
    with pytest.raises(MailboxError) as exc_info:
        parse_bodystructure(bomb)
    assert exc_info.value.code == "ERR_BODYSTRUCTURE_DEPTH"


@pytest.mark.parametrize(
    "bad_input",
    [
        b"",
        b"   ",
        b"()",
        b'("TEXT" "PLAIN")',
        b'("TEXT" "PLAIN" NIL NIL NIL "7BIT" -1)',
        b'("TEXT" "PLAIN" ("CHARSET") NIL NIL "7BIT" 10 1)',
        b'("TEXT" "PLAIN" (123 "UTF-8") NIL NIL "7BIT" 10 1)',
        b'("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1) ("EXTRA")',
        b'("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1',
        b'("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1))',
        b'("TEXT" "UNTERMINATED',
        b'("TEXT" "LINE\nBREAK")',
        b'("TEXT" {99999999}\r\nabc)',
        b'("TEXT" {abc}\r\n)',
        b'("TEXT" {2}ab)',
        b'("TEXT" {5}\r\nab)',
        b'("MIXED")',
        b"(\x01BAD)",
        b"(" + b"A" * (MAX_INPUT_BYTES + 1) + b")",
        b"({" + b"9" * 5000 + b"}\r\n)",
        b"(" + b"9" * 5000 + b")",
        b" " * (MAX_INPUT_BYTES + 1000) + b'("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1)',
        " " * (MAX_INPUT_BYTES + 1000) + '("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1)',
    ],
)
def test_malformed_inputs_fail_closed(bad_input: bytes | str) -> None:
    with pytest.raises(MailboxError) as exc_info:
        parse_bodystructure(bad_input)
    assert exc_info.value.code in STATIC_ERROR_CODES


def test_parse_sexpr_rejects_huge_digits_and_oversized_str() -> None:
    for bad in (
        b"(" + b"9" * 5000 + b")",
        b"({" + b"9" * 5000 + b"}\r\n)",
        " " * (MAX_INPUT_BYTES + 1),
    ):
        with pytest.raises(MailboxError) as exc_info:
            parse_sexpr(bad)
        assert exc_info.value.code == "ERR_BODYSTRUCTURE_PARSE"


def test_deterministic_fuzz_corpus_never_crashes() -> None:
    rng = random.Random(20261207)
    seed_samples = [
        b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 123 5)',
        b'(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 1 1)'
        b'("IMAGE" "JPEG" NIL NIL NIL "BASE64" 99) "MIXED")',
        b'("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 10 (NIL) '
        b'("TEXT" "PLAIN" NIL NIL NIL "7BIT" 1 1) 1)',
    ]
    alphabet = b'()"{}0123456789TEXTPLAINMIXEDNIL \r\n\t\\'
    for i in range(200):
        base = bytearray(seed_samples[i % len(seed_samples)])
        for _ in range(rng.randint(1, 8)):
            op = rng.randint(0, 2)
            idx = rng.randrange(len(base) + 1)
            if op == 0 and base:
                del base[rng.randrange(len(base))]
            elif op == 1:
                base.insert(idx, alphabet[rng.randrange(len(alphabet))])
            elif base:
                base[rng.randrange(len(base))] = alphabet[rng.randrange(len(alphabet))]
        try:
            parse_bodystructure(bytes(base))
        except MailboxError as exc:
            assert exc.code in STATIC_ERROR_CODES
