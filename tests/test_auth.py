"""Tests for Stage 1 @gmail.com allowlist, trace boundary, and triple-pass auth."""

from __future__ import annotations

from pathlib import Path

import pytest

from mailbox_intake.auth import (
    MAX_ALLOWLIST_ENTRIES,
    authenticate_headers,
    load_allowlist,
    parse_allowlist,
)
from mailbox_intake.errors import MailboxError

ALLOWLIST = frozenset({"alice@gmail.com"})


def _make_headers(
    *,
    top: str = "",
    from_line: str = "From: Alice <alice@gmail.com>\r\n",
    extra: str = "",
    ar: str = (
        "Authentication-Results: mx.google.com;\r\n"
        "       dkim=pass header.i=@gmail.com header.s=20230601;\r\n"
        "       spf=pass (google.com: domain of alice@gmail.com) smtp.mailfrom=alice@gmail.com;\r\n"
        "       dmarc=pass (p=NONE sp=NONE) header.from=gmail.com\r\n"
    ),
) -> bytes:
    raw = (
        f"{top}"
        "Received: by 2002:a05:6000:1234:b0:1:2:3 with SMTP id abc;\r\n"
        f"{ar}"
        "Received: from mail-sor-f41.google.com by mx.google.com with SMTPS id xyz;\r\n"
        f"{from_line}"
        "Subject: Hello\r\n"
        "Date: Mon, 07 Dec 2026 10:00:00 -0600\r\n"
        f"{extra}"
        "\r\n"
    )
    return raw.encode("utf-8")


def test_allowlist_parsing_and_limits(tmp_path: Path) -> None:
    parsed = parse_allowlist("# comment\n\nalice@Gmail.COM\nbob+work@gmail.com\na.lice@gmail.com\n")
    assert parsed == frozenset({"alice@gmail.com", "bob+work@gmail.com", "a.lice@gmail.com"})

    f = tmp_path / "allowlist.txt"
    f.write_text("alice@gmail.com\n", encoding="utf-8")
    assert load_allowlist(f) == frozenset({"alice@gmail.com"})

    ok_40 = "\n".join(f"u{i}@gmail.com" for i in range(MAX_ALLOWLIST_ENTRIES))
    assert len(parse_allowlist(ok_40)) == MAX_ALLOWLIST_ENTRIES

    too_many = "\n".join(f"u{i}@gmail.com" for i in range(MAX_ALLOWLIST_ENTRIES + 1))
    with pytest.raises(MailboxError, match="ERR_AUTH_ALLOWLIST"):
        parse_allowlist(too_many)


@pytest.mark.parametrize(
    "bad_entry",
    [
        "alice@googlemail.com",
        "alice@example.com",
        "alice",
        "a@b@gmail.com",
        "älice@gmail.com",
        "al ice@gmail.com",
        "@gmail.com",
    ],
)
def test_allowlist_rejects_invalid_entries(bad_entry: str) -> None:
    with pytest.raises(MailboxError, match="ERR_AUTH_ALLOWLIST"):
        parse_allowlist(bad_entry)


def test_authenticate_headers_happy_path_and_ignored_headers() -> None:
    raw = _make_headers(
        from_line="From: =?utf-8?b?QWxpY2U=?= <alice@gmail.com>\r\n",
        extra="Reply-To: evil@evil.com\r\nCc: bob@example.com\r\nAuto-Submitted: no\r\n",
    )
    res = authenticate_headers(raw, ALLOWLIST)
    assert res.authenticated_from == "alice@gmail.com"
    assert res.auth_evidence == {
        "authserv_id": "mx.google.com",
        "dmarc": "pass",
        "dmarc_header_from": "gmail.com",
        "dkim": "pass",
        "dkim_domain": "gmail.com",
        "spf": "pass",
        "spf_domain": "gmail.com",
    }


@pytest.mark.parametrize(
    ("from_line", "expected_code"),
    [
        ("", "ERR_AUTH_HEADER_COUNT"),
        ("From: alice@gmail.com\r\nFrom: bob@gmail.com\r\n", "ERR_AUTH_HEADER_COUNT"),
        ("From: Undisclosed recipients:;\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: MyGroup: alice@gmail.com;\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: alice@gmail.com, bob@gmail.com\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: Alice\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: alice@googlemail.com\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: a.lice@gmail.com\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: alice+tag@gmail.com\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: älice@gmail.com\r\n", "ERR_AUTH_ALLOWLIST"),
        ("From: =?utf-8?q?=C3=A4lice?=@gmail.com\r\n", "ERR_AUTH_ALLOWLIST"),
    ],
)
def test_from_header_rejections(from_line: str, expected_code: str) -> None:
    with pytest.raises(MailboxError, match=expected_code):
        authenticate_headers(_make_headers(from_line=from_line), ALLOWLIST)


@pytest.mark.parametrize(
    "boundary_header",
    [
        "From: alice@gmail.com\r\n",
        "Subject: hi\r\n",
        "Date: Mon, 07 Dec 2026 10:00:00 -0600\r\n",
        "Message-ID: <1@gmail.com>\r\n",
        "DKIM-Signature: v=1; a=rsa-sha256;\r\n",
        "Received: from external.example by mail.attacker.com;\r\n",
        "Received: from (by mx.google.com) by attacker.com;\r\n",
        'Received: from "by mx.google.com " by attacker.com;\r\n',
        "Received: from x-by mx.google.com by attacker.com;\r\n",
        "Received: from attacker.com; by mx.google.com\r\n",
    ],
)
def test_trace_boundary_cuts_before_non_google_or_message_headers(
    boundary_header: str,
) -> None:
    tail = "" if boundary_header.startswith("From:") else "From: alice@gmail.com\r\n"
    ar_below = (
        f"{boundary_header}"
        "Authentication-Results: mx.google.com;\r\n"
        " dkim=pass header.i=@gmail.com; spf=pass smtp.mailfrom=alice@gmail.com;\r\n"
        " dmarc=pass header.from=gmail.com\r\n"
        f"{tail}\r\n"
    ).encode()
    with pytest.raises(MailboxError, match="ERR_AUTH_TRACE_BOUNDARY"):
        authenticate_headers(ar_below, ALLOWLIST)


def test_duplicate_mx_google_ar_rejected() -> None:
    dup_ar = (
        "Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; "
        "spf=pass smtp.mailfrom=alice@gmail.com; dmarc=pass header.from=gmail.com\r\n"
    )
    with pytest.raises(MailboxError, match="ERR_AUTH_HEADER_COUNT"):
        authenticate_headers(_make_headers(top=dup_ar), ALLOWLIST)


def test_multiple_dkim_clauses_nested_comments_and_header_d() -> None:
    ar = (
        "Authentication-Results: mx.google.com (outer (inner; dmarc=fail));\r\n"
        "       dkim=fail header.i=@other.com;\r\n"
        "       dkim=pass header.d=gmail.com;\r\n"
        "       spf=pass smtp.mailfrom=alice@gmail.com;\r\n"
        "       dmarc=pass header.from=gmail.com\r\n"
    )
    other_ar = "Authentication-Results: other.mx.example; dkim=none\r\n"
    res = authenticate_headers(_make_headers(top=other_ar, ar=ar), ALLOWLIST)
    assert res.authenticated_from == "alice@gmail.com"


@pytest.mark.parametrize(
    "bad_ar",
    [
        "Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; "
        "spf=pass smtp.mailfrom=alice@gmail.com; dmarc=none header.from=gmail.com\r\n",
        "Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; "
        "spf=pass smtp.mailfrom=alice@gmail.com; dmarc=pass header.from=other.com\r\n",
        "Authentication-Results: mx.google.com; dkim=pass header.i=@googlemail.com; "
        "spf=pass smtp.mailfrom=alice@gmail.com; dmarc=pass header.from=gmail.com\r\n",
        "Authentication-Results: mx.google.com; dkim=pass header.d=other.com; "
        "spf=pass smtp.mailfrom=alice@gmail.com; dmarc=pass header.from=gmail.com\r\n",
        "Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; "
        "spf=pass smtp.mailfrom=<>; dmarc=pass header.from=gmail.com\r\n",
        "Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; "
        "spf=pass smtp.mailfrom=alice@other.com; dmarc=pass header.from=gmail.com\r\n",
    ],
)
def test_triple_pass_rejects_failures_and_misalignment(bad_ar: str) -> None:
    with pytest.raises(MailboxError, match="ERR_AUTH_TRIPLE_PASS"):
        authenticate_headers(_make_headers(ar=bad_ar), ALLOWLIST)


@pytest.mark.parametrize(
    "loop_hdr",
    [
        "Auto-Submitted: auto-replied\r\n",
        "Return-Path: <>\r\n",
        "Content-Type: multipart/report; report-type=delivery-status\r\n",
        "Content-Type: message/delivery-status\r\n",
        "Precedence: bulk\r\n",
        "Precedence: list\r\n",
        "Precedence: junk\r\n",
    ],
)
def test_loop_and_auto_responder_rejected(loop_hdr: str) -> None:
    with pytest.raises(MailboxError, match="ERR_AUTH_AUTO_SUBMITTED"):
        authenticate_headers(_make_headers(extra=loop_hdr), ALLOWLIST)


@pytest.mark.parametrize(
    "bad_header",
    [
        "From : evil@evil.com\r\n",
        "Authentication-Results : mx.google.com; dkim=pass\r\n",
        ": empty-name\r\n",
    ],
)
def test_malformed_header_field_name_rejected(bad_header: str) -> None:
    with pytest.raises(MailboxError, match="ERR_AUTH_TRACE_BOUNDARY"):
        authenticate_headers(_make_headers(extra=bad_header), ALLOWLIST)
