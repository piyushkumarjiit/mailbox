"""Closed static error codes and exception sanitization for mailbox."""

STATIC_ERROR_CODES: frozenset[str] = frozenset(
    {
        # Path, custody, and atomic I/O boundaries
        "ERR_SECRET_PATH_DENIED",
        "ERR_PATH_TRAVERSAL",
        "ERR_SYMLINK_REJECTED",
        "ERR_HARDLINK_REJECTED",
        "ERR_INVALID_ID",
        "ERR_ATOMIC_WRITE",
        # Stage 1/2: Poller, auth, and bounded IMAP fetch
        "ERR_AUTH_ALLOWLIST",
        "ERR_AUTH_HEADER_COUNT",
        "ERR_AUTH_TRACE_BOUNDARY",
        "ERR_AUTH_TRIPLE_PASS",
        "ERR_AUTH_AUTO_SUBMITTED",
        "ERR_IMAP_CONNECT",
        "ERR_IMAP_TIMEOUT",
        "ERR_IMAP_HEADER_CAP",
        "ERR_BODYSTRUCTURE_DEPTH",
        "ERR_BODYSTRUCTURE_PARTS",
        "ERR_BODYSTRUCTURE_PARSE",
        "ERR_QUOTA_EXCEEDED",
        # Stage 3: Sanitizer and fail-closed verifier
        "ERR_SANITIZE_UTF8",
        "ERR_SANITIZE_NON_ASCII",
        "ERR_SANITIZE_CNC_LEAK",
        "ERR_SANITIZE_HEADER_MISSING",
        "ERR_SANITIZE_FRAMING",
        "ERR_SANITIZE_SIZE_CAP",
        # Stage 4: Pull-only watcher shim
        "ERR_MAILBOX_DIR_UNAVAILABLE",
        # Closed fallback
        "ERR_INTERNAL",
    }
)


def sanitize_error(code: object) -> str:
    """Return a closed static error code; map any unknown value to ERR_INTERNAL."""
    if isinstance(code, str) and code in STATIC_ERROR_CODES:
        return code
    return "ERR_INTERNAL"


class MailboxError(Exception):
    """Exception whose message is always a closed static error code."""

    def __init__(self, code: str) -> None:
        safe_code = sanitize_error(code)
        super().__init__(safe_code)
        self.code = safe_code
