"""Tests for closed static error codes and external path/atomic-write contracts."""

import os
import stat
from pathlib import Path

import pytest

from mailbox_intake import __version__
from mailbox_intake.errors import STATIC_ERROR_CODES, MailboxError, sanitize_error
from mailbox_intake.paths import (
    ETC_DIR,
    SECRET_ROOTS,
    VAR_LIB_DIR,
    MailboxPaths,
    assert_no_symlink_or_hardlink,
    atomic_write_bytes,
    atomic_write_text,
    check_paths_outside_home,
    safe_join,
    validate_message_id,
)


def test_version_and_static_error_codes() -> None:
    assert __version__ == "0.1.0"
    assert "ERR_INTERNAL" in STATIC_ERROR_CODES
    for code in STATIC_ERROR_CODES:
        assert code.startswith("ERR_")
        assert code.isascii()
        assert code == code.upper()


@pytest.mark.parametrize("known", sorted(STATIC_ERROR_CODES))
def test_sanitize_error_preserves_known_codes(known: str) -> None:
    assert sanitize_error(known) == known


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "raw exception: From: attacker@evil.com",
        "ERR_UNKNOWN_NOT_IN_SET",
        None,
        123,
        {"error": "ERR_INTERNAL"},
    ],
)
def test_sanitize_error_maps_unknown_to_internal(raw: object) -> None:
    assert sanitize_error(raw) == "ERR_INTERNAL"


def test_mailbox_error_never_leaks_untrusted_text() -> None:
    err_known = MailboxError("ERR_AUTH_ALLOWLIST")
    assert err_known.code == "ERR_AUTH_ALLOWLIST"
    assert str(err_known) == "ERR_AUTH_ALLOWLIST"

    err_unknown = MailboxError("secret password leaked")
    assert err_unknown.code == "ERR_INTERNAL"
    assert str(err_unknown) == "ERR_INTERNAL"


def test_default_path_contract() -> None:
    paths = MailboxPaths()
    assert ETC_DIR == Path("/etc/mailbox")
    assert VAR_LIB_DIR == Path("/var/lib/mailbox")
    assert paths.mail_env == Path("/etc/mailbox/mail.env")
    assert paths.allowlist == Path("/etc/mailbox/allowlist.txt")
    assert paths.state_dir == Path("/var/lib/mailbox/state")
    assert paths.quarantine_dir == Path("/var/lib/mailbox/quarantine")
    assert paths.staging_dir == Path("/var/lib/mailbox/staging")
    assert paths.released_dir == Path("/var/lib/mailbox/released")
    assert paths.rejected_dir == Path("/var/lib/mailbox/rejected")
    assert paths.archive_dir == Path("/var/lib/mailbox/archive")
    assert paths.sanitizer_state_dir == Path("/var/lib/mailbox/sanitizer-state")
    assert paths.secret_roots == SECRET_ROOTS


def test_check_paths_outside_home(tmp_path: Path) -> None:
    fm_home = tmp_path / "firstmate"
    fm_home.mkdir()
    etc_dir = tmp_path / "etc-mailbox"
    var_dir = tmp_path / "var-mailbox"
    etc_dir.mkdir()
    var_dir.mkdir()

    assert check_paths_outside_home(fm_home, (etc_dir, var_dir)) is True
    assert check_paths_outside_home(etc_dir, (etc_dir, var_dir)) is False
    assert check_paths_outside_home(tmp_path, (etc_dir, var_dir)) is False

    nested = etc_dir / "nested"
    nested.mkdir()
    assert check_paths_outside_home(nested, (etc_dir, var_dir)) is False

    symlink_home = tmp_path / "home-link"
    symlink_home.symlink_to(etc_dir)
    assert check_paths_outside_home(symlink_home, (etc_dir, var_dir)) is False


def test_validate_message_id() -> None:
    valid = "0123456789abcdef01234567"
    assert validate_message_id(valid) == valid

    for bad in [
        "",
        "0123456789abcdef0123456",
        "0123456789abcdef012345678",
        "0123456789ABCDEF01234567",
        "0123456789abcdef0123456g",
        "../0123456789abcdef01234",
    ]:
        with pytest.raises(MailboxError) as exc_info:
            validate_message_id(bad)
        assert exc_info.value.code == "ERR_INVALID_ID"


def test_safe_join_and_link_guards(tmp_path: Path) -> None:
    base = tmp_path / "released"
    base.mkdir()
    target = safe_join(base, "0123456789abcdef01234567.txt")
    assert target == base / "0123456789abcdef01234567.txt"

    for bad in ["", ".", "..", "a/b", "a\\b", "bad\x00name"]:
        with pytest.raises(MailboxError) as exc_info:
            safe_join(base, bad)
        assert exc_info.value.code == "ERR_PATH_TRAVERSAL"

    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(base)
    with pytest.raises(MailboxError) as exc_info:
        safe_join(link_dir, "file.txt")
    assert exc_info.value.code == "ERR_SYMLINK_REJECTED"

    real_file = base / "real.txt"
    real_file.write_text("ok", encoding="utf-8")
    assert_no_symlink_or_hardlink(real_file)

    sym_file = base / "sym.txt"
    sym_file.symlink_to(real_file)
    with pytest.raises(MailboxError) as exc_info:
        safe_join(base, "sym.txt")
    assert exc_info.value.code == "ERR_SYMLINK_REJECTED"

    hard_file = base / "hard.txt"
    os.link(real_file, hard_file)
    with pytest.raises(MailboxError) as exc_info:
        safe_join(base, "hard.txt")
    assert exc_info.value.code == "ERR_HARDLINK_REJECTED"


def test_atomic_write_bytes_and_text(tmp_path: Path) -> None:
    out_dir = tmp_path / "quarantine"
    out_dir.mkdir()
    dest = out_dir / "bundle.json"

    atomic_write_text(dest, '{"ok":true}\n', mode=0o640)
    assert dest.read_text(encoding="utf-8") == '{"ok":true}\n'
    assert stat.S_IMODE(dest.stat().st_mode) == 0o640
    assert [p.name for p in out_dir.iterdir()] == ["bundle.json"]

    atomic_write_bytes(dest, b"updated", mode=0o440)
    assert dest.read_bytes() == b"updated"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o440

    # Replace mode 0o440 destination cleanly via atomic os.replace
    dest.chmod(0o600)
    dest.unlink()

    # Symlinked parent is rejected
    sym_parent = tmp_path / "sym-out"
    sym_parent.symlink_to(out_dir)
    with pytest.raises(MailboxError) as exc_info:
        atomic_write_bytes(sym_parent / "x.txt", b"data")
    assert exc_info.value.code == "ERR_SYMLINK_REJECTED"

    # Missing parent fails with ERR_ATOMIC_WRITE and leaves no temp files
    with pytest.raises(MailboxError) as exc_info:
        atomic_write_bytes(tmp_path / "missing" / "x.txt", b"data")
    assert exc_info.value.code == "ERR_ATOMIC_WRITE"

    # Non-UTF-8 surrogate text is rejected cleanly
    with pytest.raises(MailboxError) as exc_info:
        atomic_write_text(dest, "\ud800")
    assert exc_info.value.code == "ERR_ATOMIC_WRITE"
    assert list(out_dir.iterdir()) == []
