"""External path contract, symlink/hardlink guards, and atomic file writes."""

import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path

from mailbox_intake.errors import MailboxError

ETC_DIR = Path("/etc/mailbox")
VAR_LIB_DIR = Path("/var/lib/mailbox")

MAIL_ENV_PATH = ETC_DIR / "mail.env"
ALLOWLIST_PATH = ETC_DIR / "allowlist.txt"

STATE_DIR = VAR_LIB_DIR / "state"
QUARANTINE_DIR = VAR_LIB_DIR / "quarantine"
STAGING_DIR = VAR_LIB_DIR / "staging"
RELEASED_DIR = VAR_LIB_DIR / "released"
REJECTED_DIR = VAR_LIB_DIR / "rejected"
ARCHIVE_DIR = VAR_LIB_DIR / "archive"
SANITIZER_STATE_DIR = VAR_LIB_DIR / "sanitizer-state"

SECRET_ROOTS: tuple[Path, ...] = (ETC_DIR, VAR_LIB_DIR)

_MESSAGE_ID_RE = re.compile(r"^[a-f0-9]{24}$")


@dataclass(frozen=True)
class MailboxPaths:
    """Filesystem layout for mailbox configuration, state, and drop directories."""

    etc_dir: Path = ETC_DIR
    var_lib_dir: Path = VAR_LIB_DIR

    @property
    def mail_env(self) -> Path:
        return self.etc_dir / "mail.env"

    @property
    def allowlist(self) -> Path:
        return self.etc_dir / "allowlist.txt"

    @property
    def state_dir(self) -> Path:
        return self.var_lib_dir / "state"

    @property
    def quarantine_dir(self) -> Path:
        return self.var_lib_dir / "quarantine"

    @property
    def staging_dir(self) -> Path:
        return self.var_lib_dir / "staging"

    @property
    def released_dir(self) -> Path:
        return self.var_lib_dir / "released"

    @property
    def rejected_dir(self) -> Path:
        return self.var_lib_dir / "rejected"

    @property
    def archive_dir(self) -> Path:
        return self.var_lib_dir / "archive"

    @property
    def sanitizer_state_dir(self) -> Path:
        return self.var_lib_dir / "sanitizer-state"

    @property
    def secret_roots(self) -> tuple[Path, ...]:
        return (self.etc_dir, self.var_lib_dir)


def check_paths_outside_home(
    fm_home: str | Path,
    roots: tuple[Path, ...] = SECRET_ROOTS,
) -> bool:
    """Return True iff every mailbox root sits strictly outside fm_home."""
    home_real = os.path.realpath(fm_home)
    for root in roots:
        root_real = os.path.realpath(root)
        if os.path.commonpath([home_real, root_real]) in (home_real, root_real):
            return False
    return True


def validate_message_id(msg_id: str) -> str:
    """Validate a 24-char lowercase hex message ID or raise MailboxError."""
    if not isinstance(msg_id, str) or not _MESSAGE_ID_RE.fullmatch(msg_id):
        raise MailboxError("ERR_INVALID_ID")
    return msg_id


def assert_no_symlink_or_hardlink(path: Path) -> None:
    """Reject symlinks and multi-link hardlinks on an existing path."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise MailboxError("ERR_SYMLINK_REJECTED")
    if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
        raise MailboxError("ERR_HARDLINK_REJECTED")


def safe_join(base_dir: Path, filename: str) -> Path:
    """Join a single filename under base_dir, rejecting traversal and symlinks."""
    if not filename or "/" in filename or "\\" in filename or "\x00" in filename:
        raise MailboxError("ERR_PATH_TRAVERSAL")
    if filename in (".", ".."):
        raise MailboxError("ERR_PATH_TRAVERSAL")
    if base_dir.is_symlink():
        raise MailboxError("ERR_SYMLINK_REJECTED")

    candidate = base_dir / filename
    assert_no_symlink_or_hardlink(candidate)

    base_real = Path(os.path.realpath(base_dir))
    cand_parent_real = Path(os.path.realpath(candidate.parent))
    if cand_parent_real != base_real:
        raise MailboxError("ERR_PATH_TRAVERSAL")
    return candidate


def atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes to dest via temp file + fsync + fchmod + os.replace."""
    parent = dest.parent
    if not parent.is_dir() or parent.is_symlink():
        raise MailboxError("ERR_SYMLINK_REJECTED" if parent.is_symlink() else "ERR_ATOMIC_WRITE")
    assert_no_symlink_or_hardlink(dest)

    tmp_path: Path | None = None
    fd: int | None = None
    try:
        for _ in range(8):
            candidate = parent / f".tmp-{secrets.token_hex(8)}"
            try:
                fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if fd is None or tmp_path is None:
            raise MailboxError("ERR_ATOMIC_WRITE")

        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
        os.fchmod(fd, mode)
        os.close(fd)
        fd = None
        os.replace(tmp_path, dest)
        tmp_path = None
    except MailboxError:
        raise
    except OSError as exc:
        raise MailboxError("ERR_ATOMIC_WRITE") from exc
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def atomic_write_text(
    dest: Path,
    text: str,
    *,
    mode: int = 0o600,
    encoding: str = "utf-8",
) -> None:
    """Encode text strictly and write it atomically to dest."""
    try:
        payload = text.encode(encoding, errors="strict")
    except UnicodeEncodeError as exc:
        raise MailboxError("ERR_ATOMIC_WRITE") from exc
    atomic_write_bytes(dest, payload, mode=mode)
