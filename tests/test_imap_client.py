"""Tests for bounded IMAP4_SSL client (PR 5)."""

from __future__ import annotations

import base64
import imaplib
import quopri
import re

import pytest

from mailbox_intake.auth import parse_allowlist
from mailbox_intake.errors import MailboxError
from mailbox_intake.imap_client import (
    MAX_BODY_SECTION_BYTES,
    MAX_HEADER_BYTES,
    MAX_SUBJECT_BYTES,
    BoundedImapClient,
)

ALLOWLIST = parse_allowlist("alice@gmail.com\n")


def _valid_headers(
    sender: str = "alice@gmail.com",
    subject: str = "Hello Captain",
    msg_id: str = "<msg-1@mail.gmail.com>",
) -> bytes:
    return (
        f"Authentication-Results: mx.google.com;\r\n"
        f"       dkim=pass header.i=@gmail.com;\r\n"
        f"       spf=pass smtp.mailfrom={sender};\r\n"
        f"       dmarc=pass header.from=gmail.com\r\n"
        f"From: {sender}\r\n"
        f"Subject: {subject}\r\n"
        f"Message-ID: {msg_id}\r\n"
        f"\r\n"
    ).encode("ascii")


class FakeImap:
    """In-memory fake IMAP4_SSL recording all issued commands."""

    def __init__(
        self,
        *,
        uidvalidity: bytes = b"101",
        search_uids: bytes = b"41 42",
        headers: dict[int, bytes] | None = None,
        bodystructures: dict[int, list[object]] | None = None,
        parts: dict[tuple[int, str], bytes] | None = None,
    ) -> None:
        self.uidvalidity = uidvalidity
        self.search_uids = search_uids
        self.headers = headers or {}
        self.bodystructures = bodystructures or {}
        self.parts = parts or {}
        self.calls: list[tuple[object, ...]] = []
        self.closed = False

    def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
        self.calls.append(("login", user, "***"))
        return "OK", [b"Logged in"]

    def logout(self) -> tuple[str, list[bytes]]:
        self.closed = True
        self.calls.append(("logout",))
        return "BYE", [b"Logout"]

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, list[bytes]]:
        self.calls.append(("select", mailbox, readonly))
        return "OK", [b"1"]

    def response(self, code: str) -> tuple[str, list[bytes | None]]:
        self.calls.append(("response", code))
        if code == "UIDVALIDITY":
            return code, [self.uidvalidity]
        return code, [None]

    def uid(self, command: str, *args: object) -> tuple[str, list[object]]:
        self.calls.append(("uid", command, *args))
        cmd = command.upper()
        if cmd == "SEARCH":
            return "OK", [self.search_uids]
        if cmd == "FETCH":
            uid = int(str(args[0]))
            query = str(args[1])
            if query == "(BODYSTRUCTURE)":
                return "OK", self.bodystructures[uid]
            if query.startswith("(BODY.PEEK[HEADER]"):
                payload = self._slice_partial(query, self.headers[uid])
                return "OK", [
                    (b"1 (UID %d BODY[HEADER]<0> {%d}" % (uid, len(payload)), payload),
                    b")",
                ]
            if query.startswith("(BODY.PEEK["):
                section = query.split("[", 1)[1].split("]", 1)[0]
                raw = self.parts[(uid, section)]
                if isinstance(raw, list):
                    return "OK", raw
                payload = self._slice_partial(query, raw)
                return "OK", [
                    (
                        b"1 (UID %d BODY[%s]<0> {%d}" % (uid, section.encode(), len(payload)),
                        payload,
                    ),
                    b")",
                ]
        raise AssertionError(f"Unexpected IMAP command: {command} {args}")

    @staticmethod
    def _slice_partial(query: str, payload: bytes) -> bytes:
        match = re.search(r"<(\d+)\.(\d+)>", query)
        if match is None:
            return payload
        offset = int(match.group(1))
        count = int(match.group(2))
        return payload[offset : offset + count]


def _make_client(fake: FakeImap) -> BoundedImapClient:
    return BoundedImapClient(imap_factory=lambda *_a, **_kw: fake)


def test_fetch_authenticated_message_skips_images_html_and_rfc822() -> None:
    bs = (
        b"1 (UID 42 BODYSTRUCTURE ("
        b'("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 30 2 NIL NIL NIL) '
        b'("text" "html" ("charset" "utf-8") NIL NIL "7bit" 50 2 NIL NIL NIL) '
        b'("image" "png" ("name" "a.png") NIL NIL "base64" 4096 NIL '
        b'("attachment" ("filename" "a.png")) NIL) '
        b'("message" "rfc822" NIL NIL NIL "7bit" 100 '
        b'("Date" "Subj" NIL NIL NIL NIL NIL NIL NIL NIL) '
        b'("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 10 1) 5 NIL ("attachment" NIL) NIL) '
        b'"mixed" ("boundary" "b") NIL NIL))'
    )
    fake = FakeImap(
        headers={42: _valid_headers()},
        bodystructures={42: [bs]},
        parts={(42, "1"): b"New line\r\n> Quoted line"},
    )

    with _make_client(fake) as client:
        client.connect("bot@gmail.com", "app-pass")
        uv = client.select_inbox()
        uids = client.search_uids_since(42)
        msg = client.fetch_authenticated_message(42, uv, ALLOWLIST)

    assert uv == 101
    assert uids == [42]
    assert msg.auth.authenticated_from == "alice@gmail.com"
    assert msg.subject_raw == "Hello Captain"
    assert msg.message_id == "<msg-1@mail.gmail.com>"
    assert msg.body_new_raw == "New line"
    assert msg.body_quoted_raw == "> Quoted line"
    assert msg.images_skipped_pre_approval == 1
    assert msg.truncated is False

    # Verify readonly EXAMINE and zero fetches of html, image, or rfc822 sections.
    assert ("select", "INBOX", True) in fake.calls
    fetch_queries = [c[3] for c in fake.calls if len(c) >= 4 and c[0] == "uid" and c[1] == "FETCH"]
    assert fetch_queries == [
        "(BODY.PEEK[HEADER]<0.65537>)",
        "(BODYSTRUCTURE)",
        "(BODY.PEEK[1]<0.65536>)",
    ]
    assert fake.closed is True


def test_auth_failure_stops_before_bodystructure_or_body_fetch() -> None:
    fake = FakeImap(headers={10: _valid_headers(sender="evil@gmail.com")})
    with _make_client(fake) as client:
        client.connect("bot@gmail.com", "app-pass")
        with pytest.raises(MailboxError, match="ERR_AUTH_ALLOWLIST"):
            client.fetch_authenticated_message(10, 101, ALLOWLIST)

    fetch_queries = [c[3] for c in fake.calls if len(c) >= 4 and c[0] == "uid" and c[1] == "FETCH"]
    assert fetch_queries == ["(BODY.PEEK[HEADER]<0.65537>)"]


def test_header_cap_enforced() -> None:
    oversized = _valid_headers() + (b"X-Pad: " + b"a" * MAX_HEADER_BYTES)
    fake = FakeImap(headers={5: oversized})
    with _make_client(fake) as client:
        client.connect("bot@gmail.com", "app-pass")
        with pytest.raises(MailboxError, match="ERR_IMAP_HEADER_CAP"):
            client.fetch_headers(5)


def test_transfer_encodings_and_truncation_caps() -> None:
    b64_payload = base64.b64encode(b"Hello base64\n> old")
    qp_payload = quopri.encodestring(b" Caf\xc3\xa9")
    long_new = b"A" * (MAX_BODY_SECTION_BYTES + 500)
    bs = (
        b"1 (UID 7 BODYSTRUCTURE ("
        b'("text" "plain" ("charset" "utf-8") NIL NIL "base64" 18 2) '
        b'("text" "plain" ("charset" "utf-8") NIL NIL "quoted-printable" 6 1) '
        b'("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 70000 1) '
        b'"mixed"))'
    )
    fake = FakeImap(
        headers={7: _valid_headers(subject="S" * (MAX_SUBJECT_BYTES + 50))},
        bodystructures={7: [bs]},
        parts={(7, "1"): b64_payload, (7, "2"): qp_payload, (7, "3"): long_new},
    )
    with _make_client(fake) as client:
        client.connect("bot@gmail.com", "app-pass")
        msg = client.fetch_authenticated_message(7, 101, ALLOWLIST)

    assert len(msg.subject_raw.encode("utf-8")) <= MAX_SUBJECT_BYTES
    assert "Hello base64" in msg.body_new_raw
    assert "Café" in msg.body_new_raw
    assert msg.body_quoted_raw == "> old"
    assert len(msg.body_new_raw.encode("utf-8")) == MAX_BODY_SECTION_BYTES
    assert msg.truncated is True


def test_bodystructure_with_imap_literal_reconstructs() -> None:
    bs_tuple = (b'1 (UID 9 BODYSTRUCTURE ("text" "plain" ("charset" {5}', b"utf-8")
    fake = FakeImap(bodystructures={9: [bs_tuple, b') NIL NIL "7bit" 5 1))']})
    with _make_client(fake) as client:
        client.connect("bot@gmail.com", "app-pass")
        part = client.fetch_bodystructure(9)

    assert part.content_type == "text/plain"
    assert part.charset == "utf-8"


def test_timeout_and_connect_errors_map_to_static_codes() -> None:
    def raise_timeout(*_a: object, **_kw: object) -> object:
        raise TimeoutError("timed out")

    def raise_imap_err(*_a: object, **_kw: object) -> object:
        raise imaplib.IMAP4.error("auth failed")

    with BoundedImapClient(imap_factory=raise_timeout) as c1:
        with pytest.raises(MailboxError, match="ERR_IMAP_TIMEOUT"):
            c1.connect("u", "p")

    with BoundedImapClient(imap_factory=raise_imap_err) as c2:
        with pytest.raises(MailboxError, match="ERR_IMAP_CONNECT"):
            c2.connect("u", "p")


def test_bodystructure_trailing_uid_and_quoted_paren() -> None:
    bs_trailing_uid = (
        b'1 (BODYSTRUCTURE ("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 10 1) UID 42)'
    )
    bs_quoted_paren = (
        b'1 (UID 43 BODYSTRUCTURE ("text" "plain" ("name" "foo (.txt") NIL NIL "7bit" 10 1))'
    )
    fake = FakeImap(bodystructures={42: [bs_trailing_uid], 43: [bs_quoted_paren]})
    with _make_client(fake) as client:
        client.connect("bot@gmail.com", "app-pass")
        p1 = client.fetch_bodystructure(42)
        p2 = client.fetch_bodystructure(43)

    assert p1.content_type == "text/plain"
    assert p1.charset == "utf-8"
    assert p2.content_type == "text/plain"
    assert p2.params["name"] == "foo (.txt"


def test_fetch_text_part_handles_quoted_and_nil_nstring() -> None:
    bs = b'1 (UID 50 BODYSTRUCTURE ("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 0 0))'
    fake = FakeImap(
        bodystructures={50: [bs]},
        parts={
            (50, "1"): [b'1 (UID 50 BODY[1]<0> "")'],
        },
    )
    with _make_client(fake) as client:
        client.connect("bot@gmail.com", "app-pass")
        part = client.fetch_bodystructure(50)
        text_empty, trunc_empty = client.fetch_text_part(50, part)

        fake.parts[(50, "1")] = [b"1 (UID 50 BODY[1]<0> NIL)"]
        text_nil, trunc_nil = client.fetch_text_part(50, part)

        fake.parts[(50, "1")] = [b'1 (UID 50 BODY[1]<0> "hi \\"cap\\"")']
        text_quoted, trunc_quoted = client.fetch_text_part(50, part)

    assert (text_empty, trunc_empty) == ("", False)
    assert (text_nil, trunc_nil) == ("", False)
    assert (text_quoted, trunc_quoted) == ('hi "cap"', False)


def test_login_failure_closes_conn_and_leaves_disconnected() -> None:
    class BadLoginFake(FakeImap):
        def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
            self.calls.append(("login", user, "***"))
            return "NO", [b"Invalid credentials"]

    fake = BadLoginFake()
    with _make_client(fake) as client:
        with pytest.raises(MailboxError, match="ERR_IMAP_CONNECT"):
            client.connect("bot@gmail.com", "bad-pass")
        assert fake.closed is True
        with pytest.raises(MailboxError, match="ERR_IMAP_CONNECT"):
            client.select_inbox()
