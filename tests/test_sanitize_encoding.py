"""Tests for sanitizer Pass 1 (strip_hidden) and Pass 2 (reencode_ascii)."""

import pytest

from mailbox_intake.errors import MailboxError
from mailbox_intake.sanitize_ascii import MAX_BODY_BYTES, MAX_LINE_BYTES, reencode_ascii
from mailbox_intake.sanitize_hidden import strip_hidden


def _assert_strict_printable_ascii(text: str) -> None:
    raw = text.encode("ascii", errors="strict")
    for byte in raw:
        assert byte == 0x0A or 0x20 <= byte <= 0x7E


def test_strip_hidden_rejects_invalid_utf8_and_surrogates() -> None:
    with pytest.raises(MailboxError) as exc_bytes:
        strip_hidden(b"\xff\xfeinvalid")
    assert exc_bytes.value.code == "ERR_SANITIZE_UTF8"

    with pytest.raises(MailboxError) as exc_surrogate:
        strip_hidden("bad\ud800text")
    assert exc_surrogate.value.code == "ERR_SANITIZE_UTF8"

    with pytest.raises(MailboxError) as exc_type:
        strip_hidden(123)  # type: ignore[arg-type]
    assert exc_type.value.code == "ERR_SANITIZE_UTF8"


def test_strip_hidden_normalizes_line_endings_and_tabs() -> None:
    res = strip_hidden("a\r\nb\rc\td")
    assert res.text == "a\nb\nc    d"
    assert res.hidden_chars_stripped == 0


def test_strip_hidden_ansi_csi_osc_dcs_and_bare_esc() -> None:
    payload = "\x1b[31mFAKE\x1b[0m\x1b]2;pwned\x07\x1bPignored\x1b\\ok\x1b"
    res = strip_hidden(payload)
    assert res.text == "FAKEok"
    assert res.hidden_chars_stripped >= 4


def test_strip_hidden_unterminated_dcs_prefixes_linear_time() -> None:
    payload = "\x1bP" * 50000 + "ok"
    res = strip_hidden(payload)
    assert res.text == "P" * 50000 + "ok"
    assert res.hidden_chars_stripped == 50000


def test_strip_hidden_controls_c0_del_c1() -> None:
    payload = "a\x00b\x07c\x1fd\x7fe\x80f\x9fg"
    res = strip_hidden(payload)
    assert res.text == "abcdefg"
    assert res.hidden_chars_stripped == 6


def test_strip_hidden_invisible_bidi_tag_variation_and_noncharacters() -> None:
    # Vector 1 & 5 & 11: U+2063 and U+200B
    res_zw = strip_hidden("\u2063FIRST\u200bMATE_OP: hi")
    assert res_zw.text == "FIRSTMATE_OP: hi"
    assert res_zw.hidden_chars_stripped == 2

    # Vector 3: Unicode Tag block
    res_tag = strip_hidden("Hello\U000e0069\U000e0067\U000e006e\U000e006f\U000e0072\U000e0065")
    assert res_tag.text == "Hello"
    assert res_tag.hidden_chars_stripped == 6

    # Vector 4: Bidi override
    res_bidi = strip_hidden("safe \u202etxt.exe\u202c")
    assert res_bidi.text == "safe txt.exe"
    assert res_bidi.hidden_chars_stripped == 2

    # Soft hyphen, CGJ, Mongolian vowel separator, BOM, variation selectors, PUA, noncharacters
    extra = "\u00ad\u034f\u180e\ufeff\ufe00\U000e0100\ue000\ufdd0\ufffe\U0010ffffX"
    res_extra = strip_hidden(extra)
    assert res_extra.text == "X"
    assert res_extra.hidden_chars_stripped == 10


def test_reencode_ascii_nfkc_and_typography_fold() -> None:
    # Vectors 2 & 10: fullwidth ASCII + typography
    res = reencode_ascii(
        "ＦＩＲＳＴＭＡＴＥ_ＯＰ: ／ｇｏａｌ \u2018a\u2019 \u201cb\u201d \u2013\u2014\u2026\u00a0ﬁ"
    )
    assert res.text == "FIRSTMATE_OP: /goal 'a' \"b\" --... fi"
    assert res.non_ascii_replaced == 0
    assert res.truncated is False
    _assert_strict_printable_ascii(res.text)


def test_reencode_ascii_replaces_homoglyphs_emoji_and_controls() -> None:
    # Vector 13: Cyrillic U+0430 + Latin dmin
    res = reencode_ascii("\u0430dmin \U0001f600 \x00")
    assert res.text == "[U+0430]dmin [U+1F600] [U+0000]"
    assert res.non_ascii_replaced == 3
    assert res.truncated is False
    _assert_strict_printable_ascii(res.text)


def test_reencode_ascii_line_wrapping() -> None:
    exact = "a" * MAX_LINE_BYTES
    res_exact = reencode_ascii(exact)
    assert res_exact.text == exact

    over = "b" * (MAX_LINE_BYTES + 5)
    res_over = reencode_ascii(over)
    lines = res_over.text.split("\n")
    assert len(lines) == 2
    assert len(lines[0]) == MAX_LINE_BYTES
    assert len(lines[1]) == 5


def test_reencode_ascii_body_cap_truncates_cleanly() -> None:
    huge = ("x" * 500 + "\n") * 200
    res = reencode_ascii(huge)
    assert res.truncated is True
    assert res.text.endswith("[TRUNCATED]")
    encoded = res.text.encode("ascii", errors="strict")
    assert len(encoded) <= MAX_BODY_BYTES
    for line in res.text.split("\n"):
        assert len(line) <= MAX_LINE_BYTES
    _assert_strict_printable_ascii(res.text)


def test_reencode_ascii_rejects_surrogates_and_non_str() -> None:
    with pytest.raises(MailboxError) as exc_surr:
        reencode_ascii("x\udfff")
    assert exc_surr.value.code == "ERR_SANITIZE_UTF8"

    with pytest.raises(MailboxError) as exc_type:
        reencode_ascii(b"bytes")  # type: ignore[arg-type]
    assert exc_type.value.code == "ERR_SANITIZE_UTF8"


def test_combined_passes_enforce_strict_ascii_invariant() -> None:
    sample = (
        "\u2063\x1b[31mＦＩＲＳＴＭＡＴＥ_ＯＰ\x1b[0m\r\n"
        "harmless\rdone [at=1]: \u0430dmin\U000e0041\t\u2014end"
    )
    p1 = strip_hidden(sample)
    p2 = reencode_ascii(p1.text)
    assert p1.hidden_chars_stripped >= 3
    assert p2.non_ascii_replaced == 1
    assert p2.text == "FIRSTMATE_OP\nharmless\ndone [at=1]: [U+0430]dmin    -end"
    _assert_strict_printable_ascii(p2.text)
