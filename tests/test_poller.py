"""Tests for Stage 1/2 poller runner, cursor, quotas, and quarantine drop."""

from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

import mailbox_intake.poller as poller
from mailbox_intake.auth import AuthResult
from mailbox_intake.errors import STATIC_ERROR_CODES, MailboxError
from mailbox_intake.imap_client import FetchedMessage
from mailbox_intake.paths import MailboxPaths


class FakeImapClient:
    """In-memory stand-in for BoundedImapClient."""

    def __init__(
        self,
        uidvalidity: int = 100,
        messages: dict[int, FetchedMessage | MailboxError] | None = None,
        *,
        return_last_uid_on_high_min: bool = False,
    ) -> None:
        self.uidvalidity = uidvalidity
        self.messages = dict(messages or {})
        self.return_last_uid_on_high_min = return_last_uid_on_high_min
        self.fetched_uids: list[int] = []

    def select_inbox(self) -> int:
        return self.uidvalidity

    def search_uids_since(self, min_uid: int) -> list[int]:
        uids = sorted(uid for uid in self.messages if uid >= min_uid)
        if not uids and self.return_last_uid_on_high_min and self.messages:
            return [max(self.messages)]
        return uids

    def fetch_authenticated_message(
        self, uid: int, uidvalidity: int, allowlist: frozenset[str]
    ) -> FetchedMessage:
        assert allowlist
        self.fetched_uids.append(uid)
        item = self.messages[uid]
        if isinstance(item, MailboxError):
            raise item
        return item


def _make_msg(
    uid: int,
    *,
    sender: str = "alice@gmail.com",
    subject: str = "Hello",
    body_new: str = "Hi there",
    body_quoted: str = "",
    message_id: str | None = None,
    images_skipped: int = 0,
    truncated: bool = False,
) -> FetchedMessage:
    ev = {"dmarc": "pass", "dkim": "pass", "spf": "pass", "domain": "gmail.com"}
    mid = message_id or f"<msg-{uid}@mail.gmail.com>"
    return FetchedMessage(
        100,
        uid,
        mid,
        AuthResult(sender, ev),
        subject,
        body_new,
        body_quoted,
        truncated,
        images_skipped,
    )


@pytest.fixture
def paths(tmp_path: Path) -> MailboxPaths:
    etc_dir, var_lib = tmp_path / "etc", tmp_path / "var_lib"
    etc_dir.mkdir()
    (var_lib / "state").mkdir(parents=True)
    (var_lib / "quarantine").mkdir(parents=True)
    (etc_dir / "allowlist.txt").write_text("alice@gmail.com\nbob@gmail.com\n", encoding="utf-8")
    (etc_dir / "mail.env").write_text(
        "FM_MAIL_USER=\"inbox@gmail.com\"\nFM_MAIL_PASS='app-pass-16chars'\n", encoding="utf-8"
    )
    return MailboxPaths(etc_dir=etc_dir, var_lib_dir=var_lib)


def test_load_mail_env_valid_and_errors(paths: MailboxPaths, tmp_path: Path) -> None:
    cfg = poller.load_mail_env(paths.mail_env)
    assert (cfg.user, cfg.password, cfg.imap_host) == (
        "inbox@gmail.com",
        "app-pass-16chars",
        "imap.gmail.com",
    )
    bad_env = tmp_path / "bad.env"
    bad_env.write_text("FM_MAIL_USER=only\n", encoding="utf-8")
    with pytest.raises(MailboxError, match="ERR_IMAP_CONNECT"):
        poller.load_mail_env(bad_env)
    sym = tmp_path / "sym.env"
    os.symlink(paths.mail_env, sym)
    with pytest.raises(MailboxError, match="ERR_SYMLINK_REJECTED"):
        poller.load_mail_env(sym)


def test_poll_once_drops_atomic_quarantine_bundle(paths: MailboxPaths) -> None:
    now = datetime(2026, 12, 7, 15, 30, 0, tzinfo=UTC)
    client = FakeImapClient(messages={1: _make_msg(1, images_skipped=2, truncated=True)})
    summary = poller.poll_once(paths, client=client, now=now)
    assert summary.accepted == 1 and len(summary.quarantine_ids) == 1

    qid = summary.quarantine_ids[0]
    qfile = paths.quarantine_dir / f"{qid}.json"
    assert stat.S_IMODE(qfile.stat().st_mode) == 0o640
    bundle = json.loads(qfile.read_text(encoding="utf-8"))
    assert bundle["id"] == qid
    assert bundle["received_utc"] == "2026-12-07T15:30:00Z"
    assert bundle["authenticated_from"] == "alice@gmail.com"
    assert bundle["truncated"] is True and bundle["images_skipped_pre_approval"] == 2
    assert bundle["quotas_snapshot"]["global_count"] == 1
    assert stat.S_IMODE((paths.state_dir / "cursor.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((paths.state_dir / "quotas.json").stat().st_mode) == 0o600


def test_poll_once_skips_rfc3501_high_uid_and_dedups_on_uidvalidity_change(
    paths: MailboxPaths,
) -> None:
    now = datetime(2026, 12, 7, 15, 30, 0, tzinfo=UTC)
    msg1 = _make_msg(1, message_id="<m1@gmail.com>", body_new="first")
    client1 = FakeImapClient(100, {1: msg1}, return_last_uid_on_high_min=True)
    assert poller.poll_once(paths, client=client1, now=now).accepted == 1

    client1.fetched_uids.clear()
    assert poller.poll_once(paths, client=client1, now=now).accepted == 0
    assert client1.fetched_uids == []

    msg10_dup = _make_msg(10, message_id="<m1@gmail.com>", body_new="first")
    msg11_new = _make_msg(11, message_id="<m2@gmail.com>", body_new="second")
    summary3 = poller.poll_once(
        paths, client=FakeImapClient(200, {10: msg10_dup, 11: msg11_new}), now=now
    )
    assert (summary3.dedup_skipped, summary3.accepted) == (1, 1)
    cursor = poller.load_cursor(paths.state_dir)
    assert (cursor.uidvalidity, cursor.last_uid) == (200, 11)


def test_poll_once_records_auth_rejection_and_handles_transient_error(paths: MailboxPaths) -> None:
    client = FakeImapClient(
        100,
        {
            1: MailboxError("ERR_AUTH_TRIPLE_PASS"),
            2: _make_msg(2),
            3: MailboxError("ERR_IMAP_TIMEOUT"),
        },
    )
    with pytest.raises(MailboxError, match="ERR_IMAP_TIMEOUT"):
        poller.poll_once(paths, client=client, now=datetime(2026, 12, 7, 15, 30, 0, tzinfo=UTC))
    cursor = poller.load_cursor(paths.state_dir)
    assert cursor.last_uid == 2
    assert cursor.rejected == [{"uidvalidity": 100, "uid": 1, "error": "ERR_AUTH_TRIPLE_PASS"}]
    assert len(list(paths.quarantine_dir.glob("*.json"))) == 1


def test_poll_once_enforces_daily_quotas_and_rolls_utc_date(paths: MailboxPaths) -> None:
    day1 = datetime(2026, 12, 7, 23, 55, 0, tzinfo=UTC)
    client = FakeImapClient(
        100, {i: _make_msg(i, subject=f"New {i}", body_new=f"Body {i}") for i in range(1, 8)}
    )
    s1 = poller.poll_once(paths, client=client, now=day1)
    c1 = poller.load_cursor(paths.state_dir)
    assert (s1.accepted, s1.deferred, c1.last_uid, c1.deferred_uids) == (5, 2, 7, [6, 7])
    client.messages[6] = _make_msg(6, subject="Re: New 1", body_new="Reply", body_quoted="> old")
    s2 = poller.poll_once(paths, client=client, now=day1)
    assert (s2.accepted, s2.deferred, poller.load_cursor(paths.state_dir).deferred_uids) == (
        1,
        1,
        [7],
    )
    s3 = poller.poll_once(paths, client=client, now=datetime(2026, 12, 8, 0, 5, 0, tzinfo=UTC))
    assert (
        s3.accepted,
        s3.deferred,
        poller.load_cursor(paths.state_dir).deferred_uids,
        poller.load_quotas(paths.state_dir, "2026-12-08").global_count,
    ) == (1, 0, [], 1)


def test_poll_once_over_quota_sender_does_not_block_other_senders_or_followups(
    paths: MailboxPaths,
) -> None:
    day1 = datetime(2026, 12, 7, 15, 0, 0, tzinfo=UTC)
    day2 = datetime(2026, 12, 8, 0, 5, 0, tzinfo=UTC)
    msgs: dict[int, FetchedMessage | MailboxError] = {
        i: _make_msg(i, sender="alice@gmail.com", subject=f"New {i}", body_new=f"Body {i}")
        for i in range(1, 7)
    }
    msgs[7] = _make_msg(7, sender="bob@gmail.com", subject="Bob hello", body_new="From Bob")
    msgs[8] = _make_msg(
        8,
        sender="alice@gmail.com",
        subject="Re: New 1",
        body_new="Follow-up",
        body_quoted="> Body 1",
    )
    client = FakeImapClient(100, msgs, return_last_uid_on_high_min=True)

    s1 = poller.poll_once(paths, client=client, now=day1)
    c1 = poller.load_cursor(paths.state_dir)
    assert (s1.accepted, s1.deferred, c1.last_uid, c1.deferred_uids) == (7, 1, 8, [6])

    client.fetched_uids.clear()
    s2 = poller.poll_once(paths, client=client, now=day1)
    assert (s2.accepted, s2.deferred, client.fetched_uids) == (0, 1, [6])

    client.fetched_uids.clear()
    s3 = poller.poll_once(paths, client=client, now=day2)
    c3 = poller.load_cursor(paths.state_dir)
    assert (s3.accepted, s3.deferred, client.fetched_uids, c3.last_uid, c3.deferred_uids) == (
        1,
        0,
        [6],
        8,
        [],
    )
    assert poller.load_quotas(paths.state_dir, "2026-12-08").global_count == 1

    client.fetched_uids.clear()
    s4 = poller.poll_once(paths, client=client, now=day2)
    assert (s4.accepted, s4.deferred, client.fetched_uids) == (0, 0, [])
    assert len(list(paths.quarantine_dir.glob("*.json"))) == 8


def test_poll_once_enforces_global_quota_and_rejects_symlinks(
    paths: MailboxPaths, tmp_path: Path
) -> None:
    (paths.state_dir / "quotas.json").write_text(
        json.dumps(
            {"date": "2026-12-07", "global_count": 100, "sender_accepted": {}, "sender_new": {}}
        ),
        encoding="utf-8",
    )
    summary = poller.poll_once(
        paths,
        client=FakeImapClient(100, {1: _make_msg(1)}),
        now=datetime(2026, 12, 7, 12, 0, tzinfo=UTC),
    )
    assert (summary.accepted, summary.deferred) == (0, 1)

    target = tmp_path / "outside.json"
    target.write_text("{}", encoding="utf-8")
    (paths.state_dir / "cursor.json").unlink()
    os.symlink(target, paths.state_dir / "cursor.json")
    with pytest.raises(MailboxError, match="ERR_SYMLINK_REJECTED"):
        poller.poll_once(paths, client=FakeImapClient())


def test_cli_main_success_and_sanitized_errors(
    paths: MailboxPaths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (paths.etc_dir / "mail.env").unlink()
    assert (
        poller.main(["--etc-dir", str(paths.etc_dir), "--var-lib-dir", str(paths.var_lib_dir)]) == 1
    )
    assert capsys.readouterr().out.strip() in STATIC_ERROR_CODES

    monkeypatch.setattr(
        "mailbox_intake.poller.poll_once",
        lambda _paths: poller.PollSummary(uidvalidity=100, accepted=2, rejected=1),
    )
    assert (
        poller.main(["--etc-dir", str(paths.etc_dir), "--var-lib-dir", str(paths.var_lib_dir)]) == 0
    )
    assert "uidvalidity=100 accepted=2 rejected=1" in capsys.readouterr().out


def test_poll_once_rejects_allowlist_and_etc_dir_symlinks(
    paths: MailboxPaths, tmp_path: Path
) -> None:
    real_allow = tmp_path / "real_allow.txt"
    real_allow.write_text("alice@gmail.com\n", encoding="utf-8")
    paths.allowlist.unlink()
    os.symlink(real_allow, paths.allowlist)
    with pytest.raises(MailboxError, match="ERR_SYMLINK_REJECTED"):
        poller.poll_once(paths, client=FakeImapClient())

    sym_etc = tmp_path / "sym_etc"
    os.symlink(paths.etc_dir, sym_etc)
    with pytest.raises(MailboxError, match="ERR_SYMLINK_REJECTED"):
        poller.poll_once(
            MailboxPaths(etc_dir=sym_etc, var_lib_dir=paths.var_lib_dir),
            client=FakeImapClient(),
        )


def test_poll_once_persists_completed_progress_on_quarantine_write_error(
    paths: MailboxPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime(2026, 12, 7, 15, 30, 0, tzinfo=UTC)
    client = FakeImapClient(100, {1: _make_msg(1), 2: _make_msg(2)})
    orig_write = poller._write_quarantine_bundle
    calls = 0

    def flaky_write(
        qdir: Path, msg: FetchedMessage, received_utc: str, snapshot: dict[str, int | str]
    ) -> str:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise MailboxError("ERR_ATOMIC_WRITE")
        return orig_write(qdir, msg, received_utc, snapshot)

    monkeypatch.setattr(poller, "_write_quarantine_bundle", flaky_write)
    with pytest.raises(MailboxError, match="ERR_ATOMIC_WRITE"):
        poller.poll_once(paths, client=client, now=now)

    assert poller.load_cursor(paths.state_dir).last_uid == 1
    assert poller.load_quotas(paths.state_dir, "2026-12-07").global_count == 1
    assert len(list(paths.quarantine_dir.glob("*.json"))) == 1

    monkeypatch.setattr(poller, "_write_quarantine_bundle", orig_write)
    client.fetched_uids.clear()
    summary = poller.poll_once(paths, client=client, now=now)
    assert client.fetched_uids == [2]
    assert summary.accepted == 1
    assert poller.load_quotas(paths.state_dir, "2026-12-07").global_count == 2
    assert len(list(paths.quarantine_dir.glob("*.json"))) == 2


@pytest.mark.parametrize(
    "payload",
    [
        {"uidvalidity": True, "last_uid": 0},
        {"uidvalidity": -1, "last_uid": 0},
        {"uidvalidity": 100, "last_uid": True},
        {"uidvalidity": 100, "last_uid": -1},
        {"uidvalidity": 100, "last_uid": 0, "deferred_uids": "bad"},
        {"uidvalidity": 100, "last_uid": 0, "deferred_uids": [True]},
        {"uidvalidity": 100, "last_uid": 0, "deferred_uids": [-1]},
        {"uidvalidity": 100, "last_uid": 0, "deferred_uids": [0]},
    ],
)
def test_load_cursor_rejects_invalid_int_fields(
    paths: MailboxPaths, payload: dict[str, object]
) -> None:
    (paths.state_dir / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(MailboxError, match="ERR_INTERNAL"):
        poller.load_cursor(paths.state_dir)


@pytest.mark.parametrize(
    "payload",
    [
        {"date": "2026-12-07", "global_count": True, "sender_accepted": {}, "sender_new": {}},
        {"date": "2026-12-07", "global_count": -1, "sender_accepted": {}, "sender_new": {}},
        {
            "date": "2026-12-07",
            "global_count": 0,
            "sender_accepted": {"alice@gmail.com": "bad"},
            "sender_new": {},
        },
        {
            "date": "2026-12-07",
            "global_count": 0,
            "sender_accepted": {"alice@gmail.com": True},
            "sender_new": {},
        },
        {
            "date": "2026-12-07",
            "global_count": 0,
            "sender_accepted": {},
            "sender_new": {"alice@gmail.com": None},
        },
        {
            "date": "2026-12-07",
            "global_count": 0,
            "sender_accepted": {},
            "sender_new": {"alice@gmail.com": -2},
        },
    ],
)
def test_load_quotas_rejects_invalid_int_fields(
    paths: MailboxPaths, payload: dict[str, object]
) -> None:
    (paths.state_dir / "quotas.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(MailboxError, match="ERR_INTERNAL"):
        poller.load_quotas(paths.state_dir, "2026-12-07")


def test_expunged_deferred_uid_is_pruned_and_does_not_wedge_poller(paths: MailboxPaths) -> None:
    msgs = {uid: _make_msg(uid, sender="alice@gmail.com") for uid in range(1, 7)}
    client = FakeImapClient(messages=msgs)
    day1 = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)

    s1 = poller.poll_once(paths, client=client, now=day1)
    assert (s1.accepted, s1.deferred) == (5, 1)
    assert poller.load_cursor(paths.state_dir).deferred_uids == [6]

    del client.messages[6]
    client.messages[7] = _make_msg(7, sender="bob@gmail.com")
    client.fetched_uids.clear()

    s2 = poller.poll_once(paths, client=client, now=day1)
    assert s2.accepted == 1
    assert client.fetched_uids == [7]
    assert poller.load_cursor(paths.state_dir).deferred_uids == []
