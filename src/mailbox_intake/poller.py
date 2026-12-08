"""Stage 1/2 poller runner: cursor, daily quotas, and atomic quarantine drop."""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from mailbox_intake.auth import load_allowlist
from mailbox_intake.errors import MailboxError, sanitize_error
from mailbox_intake.imap_client import BoundedImapClient, FetchedMessage
from mailbox_intake.paths import (
    ETC_DIR,
    VAR_LIB_DIR,
    MailboxPaths,
    assert_no_symlink_or_hardlink,
    atomic_write_text,
    safe_join,
    validate_message_id,
)

MAX_NEW_PER_SENDER_DAY = 5
MAX_ACCEPTED_PER_SENDER_DAY = 20
MAX_GLOBAL_DAY = 100
MAX_SEEN_HASHES = 5000
MAX_REJECTED_RECORDS = 500
_TRANSIENT_ERRORS = frozenset({"ERR_IMAP_CONNECT", "ERR_IMAP_TIMEOUT"})


@dataclass(frozen=True)
class MailConfig:
    """Credentials and host loaded from mail.env."""

    user: str
    password: str
    imap_host: str = "imap.gmail.com"


@dataclass
class CursorState:
    """Persisted UIDVALIDITY, highest processed UID, seen hashes, rejections, and deferred UIDs."""

    uidvalidity: int | None = None
    last_uid: int = 0
    seen_hashes: list[str] = field(default_factory=list)
    rejected: list[dict[str, object]] = field(default_factory=list)
    deferred_uids: list[int] = field(default_factory=list)

    def record_seen(self, key: str) -> None:
        if key not in self.seen_hashes:
            self.seen_hashes.append(key)
            if len(self.seen_hashes) > MAX_SEEN_HASHES:
                del self.seen_hashes[: len(self.seen_hashes) - MAX_SEEN_HASHES]

    def record_rejection(self, uidvalidity: int, uid: int, error_code: str) -> None:
        self.rejected.append(
            {"uidvalidity": uidvalidity, "uid": uid, "error": sanitize_error(error_code)}
        )
        if len(self.rejected) > MAX_REJECTED_RECORDS:
            del self.rejected[: len(self.rejected) - MAX_REJECTED_RECORDS]

    def defer_uid(self, uid: int) -> None:
        if uid not in self.deferred_uids:
            self.deferred_uids.append(uid)
            self.deferred_uids.sort()

    def resolve_uid(self, uid: int) -> None:
        if uid in self.deferred_uids:
            self.deferred_uids.remove(uid)
        self.last_uid = max(self.last_uid, uid)


@dataclass
class QuotaState:
    """Persisted daily rate-limit counters (UTC date)."""

    date: str
    global_count: int = 0
    sender_accepted: dict[str, int] = field(default_factory=dict)
    sender_new: dict[str, int] = field(default_factory=dict)

    def roll_date(self, today: str) -> None:
        if self.date != today:
            self.date, self.global_count = today, 0
            self.sender_accepted.clear()
            self.sender_new.clear()

    def can_accept(self, sender: str, *, is_followup: bool) -> bool:
        if (
            self.global_count >= MAX_GLOBAL_DAY
            or self.sender_accepted.get(sender, 0) >= MAX_ACCEPTED_PER_SENDER_DAY
        ):
            return False
        return is_followup or self.sender_new.get(sender, 0) < MAX_NEW_PER_SENDER_DAY

    def preview_accept(self, sender: str, *, is_followup: bool) -> dict[str, int | str]:
        return {
            "date": self.date,
            "global_count": self.global_count + 1,
            "sender_accepted": self.sender_accepted.get(sender, 0) + 1,
            "sender_new": self.sender_new.get(sender, 0) + (0 if is_followup else 1),
        }

    def record_accept(self, sender: str, *, is_followup: bool) -> dict[str, int | str]:
        snapshot = self.preview_accept(sender, is_followup=is_followup)
        self.global_count = int(snapshot["global_count"])
        self.sender_accepted[sender] = int(snapshot["sender_accepted"])
        if not is_followup:
            self.sender_new[sender] = int(snapshot["sender_new"])
        return snapshot


@dataclass(frozen=True)
class PollSummary:
    """Summary of a single poller run."""

    uidvalidity: int
    accepted: int = 0
    rejected: int = 0
    dedup_skipped: int = 0
    deferred: int = 0
    quarantine_ids: tuple[str, ...] = ()


def load_mail_env(path: Path) -> MailConfig:
    """Load FM_MAIL_USER, FM_MAIL_PASS, and optional FM_IMAP_HOST from mail.env."""
    assert_no_symlink_or_hardlink(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise MailboxError("ERR_IMAP_CONNECT") from exc

    values: dict[str, str] = {}
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = (p.strip() for p in line.split("=", 1))
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = val

    user, password = values.get("FM_MAIL_USER", "").strip(), values.get("FM_MAIL_PASS", "")
    imap_host = values.get("FM_IMAP_HOST", "imap.gmail.com").strip() or "imap.gmail.com"
    if not user or not password:
        raise MailboxError("ERR_IMAP_CONNECT")
    return MailConfig(user=user, password=password, imap_host=imap_host)


def _read_json_file(path: Path) -> dict[str, object] | None:
    assert_no_symlink_or_hardlink(path)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MailboxError("ERR_INTERNAL") from exc
    if not isinstance(data, dict):
        raise MailboxError("ERR_INTERNAL")
    return data


def _write_json_file(state_dir: Path, name: str, payload: dict[str, object]) -> None:
    atomic_write_text(safe_join(state_dir, name), json.dumps(payload, indent=2) + "\n")


def _require_int(val: object, *, min_value: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < min_value:
        raise MailboxError("ERR_INTERNAL")
    return val


def load_cursor(state_dir: Path) -> CursorState:
    """Load cursor.json from state_dir or return a fresh CursorState."""
    data = _read_json_file(safe_join(state_dir, "cursor.json"))
    if data is None:
        return CursorState()
    raw_uidv = data.get("uidvalidity")
    uidv = None if raw_uidv is None else _require_int(raw_uidv)
    last_uid = _require_int(data.get("last_uid", 0))
    seen, rejected = data.get("seen_hashes", []), data.get("rejected", [])
    deferred_raw = data.get("deferred_uids", [])
    if not isinstance(seen, list) or not all(isinstance(x, str) for x in seen):
        raise MailboxError("ERR_INTERNAL")
    if not isinstance(rejected, list) or not all(isinstance(x, dict) for x in rejected):
        raise MailboxError("ERR_INTERNAL")
    if not isinstance(deferred_raw, list):
        raise MailboxError("ERR_INTERNAL")
    deferred_uids = sorted({_require_int(x, min_value=1) for x in deferred_raw})
    return CursorState(
        uidv,
        last_uid,
        list(seen[-MAX_SEEN_HASHES:]),
        list(rejected[-MAX_REJECTED_RECORDS:]),
        deferred_uids,
    )


def save_cursor(state_dir: Path, cursor: CursorState) -> None:
    """Atomically persist cursor.json with mode 0600."""
    _write_json_file(
        state_dir,
        "cursor.json",
        {
            "uidvalidity": cursor.uidvalidity,
            "last_uid": cursor.last_uid,
            "seen_hashes": cursor.seen_hashes[-MAX_SEEN_HASHES:],
            "rejected": cursor.rejected[-MAX_REJECTED_RECORDS:],
            "deferred_uids": cursor.deferred_uids,
        },
    )


def load_quotas(state_dir: Path, today: str) -> QuotaState:
    """Load quotas.json from state_dir and roll counters if UTC date changed."""
    data = _read_json_file(safe_join(state_dir, "quotas.json"))
    if data is None:
        return QuotaState(date=today)
    date_val = data.get("date")
    if not isinstance(date_val, str):
        raise MailboxError("ERR_INTERNAL")
    global_count = _require_int(data.get("global_count", 0))
    sa, sn = data.get("sender_accepted", {}), data.get("sender_new", {})
    if not isinstance(sa, dict) or not isinstance(sn, dict):
        raise MailboxError("ERR_INTERNAL")
    state = QuotaState(
        date_val,
        global_count,
        {k: _require_int(v) for k, v in sa.items()},
        {k: _require_int(v) for k, v in sn.items()},
    )
    state.roll_date(today)
    return state


def save_quotas(state_dir: Path, quotas: QuotaState) -> None:
    """Atomically persist quotas.json with mode 0600."""
    _write_json_file(
        state_dir,
        "quotas.json",
        {
            "date": quotas.date,
            "global_count": quotas.global_count,
            "sender_accepted": quotas.sender_accepted,
            "sender_new": quotas.sender_new,
        },
    )


def _dedup_key(msg: FetchedMessage) -> str:
    content = f"{msg.subject_raw}\n{msg.body_new_raw}\n{msg.body_quoted_raw}".encode()
    return f"{msg.message_id or ''}|{hashlib.sha256(content).hexdigest()}"


def _is_followup(msg: FetchedMessage) -> bool:
    return msg.subject_raw.lstrip().lower().startswith("re:") or bool(msg.body_quoted_raw)


def _write_quarantine_bundle(
    quarantine_dir: Path,
    msg: FetchedMessage,
    received_utc: str,
    quotas_snapshot: dict[str, int | str],
) -> str:
    msg_id = validate_message_id(secrets.token_hex(12))
    bundle = {
        "id": msg_id,
        "received_utc": received_utc,
        "uidvalidity": msg.uidvalidity,
        "uid": msg.uid,
        "authenticated_from": msg.auth.authenticated_from,
        "auth_evidence": msg.auth.auth_evidence,
        "subject_raw": msg.subject_raw,
        "body_new_raw": msg.body_new_raw,
        "body_quoted_raw": msg.body_quoted_raw,
        "truncated": msg.truncated,
        "images_skipped_pre_approval": msg.images_skipped_pre_approval,
        "quotas_snapshot": quotas_snapshot,
    }
    dest = safe_join(quarantine_dir, f"{msg_id}.json")
    atomic_write_text(dest, json.dumps(bundle, ensure_ascii=True, indent=2) + "\n", mode=0o640)
    return msg_id


def _run_with_client(
    client: BoundedImapClient,
    paths: MailboxPaths,
    allowlist: frozenset[str],
    utc_now: datetime,
) -> PollSummary:
    cursor = load_cursor(paths.state_dir)
    quotas = load_quotas(paths.state_dir, utc_now.strftime("%Y-%m-%d"))
    received_utc = utc_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    uidvalidity = client.select_inbox()

    if cursor.uidvalidity != uidvalidity:
        cursor.uidvalidity = uidvalidity
        cursor.last_uid = 0
        cursor.deferred_uids.clear()

    accepted = rejected = dedup_skipped = deferred = 0
    quarantine_ids: list[str] = []

    search_min = (
        min(cursor.deferred_uids[0], cursor.last_uid + 1)
        if cursor.deferred_uids
        else cursor.last_uid + 1
    )
    live_uids = client.search_uids_since(search_min)
    live_set = set(live_uids)
    cursor.deferred_uids = [uid for uid in cursor.deferred_uids if uid in live_set]
    active_deferred = set(cursor.deferred_uids)
    new_uids = [uid for uid in live_uids if uid > cursor.last_uid and uid not in active_deferred]
    uids_to_process = list(cursor.deferred_uids) + new_uids

    try:
        for uid in uids_to_process:
            try:
                msg = client.fetch_authenticated_message(uid, uidvalidity, allowlist)
            except MailboxError as exc:
                if exc.code in _TRANSIENT_ERRORS:
                    raise
                cursor.record_rejection(uidvalidity, uid, exc.code)
                cursor.resolve_uid(uid)
                rejected += 1
                continue

            dkey = _dedup_key(msg)
            if dkey in cursor.seen_hashes:
                cursor.resolve_uid(uid)
                dedup_skipped += 1
                continue

            sender = msg.auth.authenticated_from
            followup = _is_followup(msg)
            if not quotas.can_accept(sender, is_followup=followup):
                deferred += 1
                if quotas.global_count >= MAX_GLOBAL_DAY:
                    break
                cursor.defer_uid(uid)
                cursor.last_uid = max(cursor.last_uid, uid)
                continue

            snapshot = quotas.preview_accept(sender, is_followup=followup)
            qid = _write_quarantine_bundle(paths.quarantine_dir, msg, received_utc, snapshot)
            quotas.record_accept(sender, is_followup=followup)
            quarantine_ids.append(qid)
            cursor.record_seen(dkey)
            cursor.resolve_uid(uid)
            accepted += 1
    finally:
        save_quotas(paths.state_dir, quotas)
        save_cursor(paths.state_dir, cursor)
    return PollSummary(
        uidvalidity=uidvalidity,
        accepted=accepted,
        rejected=rejected,
        dedup_skipped=dedup_skipped,
        deferred=deferred,
        quarantine_ids=tuple(quarantine_ids),
    )


def poll_once(
    paths: MailboxPaths | None = None,
    *,
    client: BoundedImapClient | None = None,
    now: datetime | None = None,
) -> PollSummary:
    """Run one bounded poll cycle and drop accepted bundles into quarantine/."""
    resolved_paths = paths or MailboxPaths()
    utc_now = (now or datetime.now(UTC)).astimezone(UTC)
    allowlist = load_allowlist(safe_join(resolved_paths.etc_dir, "allowlist.txt"))
    if client is not None:
        return _run_with_client(client, resolved_paths, allowlist, utc_now)
    cfg = load_mail_env(safe_join(resolved_paths.etc_dir, "mail.env"))
    with BoundedImapClient(host=cfg.imap_host) as owned_client:
        owned_client.connect(cfg.user, cfg.password)
        return _run_with_client(owned_client, resolved_paths, allowlist, utc_now)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for mailbox-poller."""
    parser = argparse.ArgumentParser(description="Bounded Gmail Stage 1/2 poller")
    parser.add_argument("--etc-dir", type=Path, default=ETC_DIR)
    parser.add_argument("--var-lib-dir", type=Path, default=VAR_LIB_DIR)
    args = parser.parse_args(argv)
    try:
        s = poll_once(MailboxPaths(etc_dir=args.etc_dir, var_lib_dir=args.var_lib_dir))
    except MailboxError as exc:
        print(exc.code)
        return 1
    except Exception:
        print(sanitize_error(None))
        return 1
    print(
        f"ok uidvalidity={s.uidvalidity} accepted={s.accepted} "
        f"rejected={s.rejected} dedup={s.dedup_skipped} deferred={s.deferred}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
