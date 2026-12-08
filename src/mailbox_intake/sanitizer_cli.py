"""Sanitizer CLI: orchestrates Passes 1-4 over quarantine/ -> staging/ -> released/."""

import argparse
import json
import sys
from pathlib import Path

from mailbox_intake.errors import MailboxError, sanitize_error
from mailbox_intake.paths import (
    MailboxPaths,
    assert_no_symlink_or_hardlink,
    atomic_write_text,
    safe_join,
    validate_message_id,
)
from mailbox_intake.sanitize_ascii import reencode_ascii
from mailbox_intake.sanitize_cnc import (
    NeutralizeCncResult,
    neutralize_cnc,
    render_released_document,
)
from mailbox_intake.sanitize_hidden import strip_hidden
from mailbox_intake.sanitize_verify import (
    MAX_RELEASED_BYTES,
    VerifyResult,
    _safe_unlink,
    verify_and_publish,
    write_rejection,
)


def _compose_raw_body(bundle: dict[str, object]) -> str:
    """Extract and combine subject, new body, and quoted body from a quarantine bundle."""
    subject = bundle.get("subject_raw", "")
    body_new = bundle.get("body_new_raw", "")
    body_quoted = bundle.get("body_quoted_raw", "")

    if (
        not isinstance(subject, str)
        or not isinstance(body_new, str)
        or not isinstance(body_quoted, str)
    ):
        raise MailboxError("ERR_SANITIZE_UTF8")

    parts: list[str] = []
    if subject:
        parts.append(f"Subject: {subject}")
    if body_new:
        parts.append(body_new)
    if body_quoted:
        parts.append(f"--- Quoted ---\n{body_quoted}")
    return "\n\n".join(parts) if parts else "(empty body)"


def _is_processed(msg_id: str, *, paths: MailboxPaths) -> bool:
    """Return True if msg_id already has a state marker or released/rejected output."""
    done_path = safe_join(paths.sanitizer_state_dir, f"{msg_id}.done")
    released_path = safe_join(paths.released_dir, f"{msg_id}.txt")
    rejected_path = safe_join(paths.rejected_dir, f"{msg_id}.json")
    return done_path.exists() or released_path.exists() or rejected_path.exists()


def _mark_processed(msg_id: str, *, paths: MailboxPaths) -> None:
    """Record msg_id in sanitizer-state/ so quarantine bundles are processed once."""
    done_path = safe_join(paths.sanitizer_state_dir, f"{msg_id}.done")
    atomic_write_text(done_path, "done\n", mode=0o600, encoding="ascii")


def _fit_cnc_to_budget(
    *,
    mailbox_id: str,
    authenticated_from: str,
    hidden_chars_stripped: int,
    cnc_result: NeutralizeCncResult,
    max_bytes: int = MAX_RELEASED_BYTES,
) -> str:
    """Render document and truncate quoted body lines if needed to fit max_bytes."""
    document = render_released_document(
        mailbox_id=mailbox_id,
        authenticated_from=authenticated_from,
        hidden_chars_stripped=hidden_chars_stripped,
        cnc_result=cnc_result,
    )
    if len(document.encode("ascii")) <= max_bytes:
        return document

    overhead = len(document.encode("ascii")) - len(cnc_result.quoted_body.encode("ascii"))
    budget = max_bytes - overhead
    trunc_line = "| [TRUNCATED]"
    if budget < len(trunc_line):
        raise MailboxError("ERR_SANITIZE_SIZE_CAP")

    kept: list[str] = []
    used = 0
    reserve = len(trunc_line)
    for line in cnc_result.quoted_body.split("\n"):
        added = len(line) + (1 if kept else 0)
        if used + added + 1 + reserve > budget:
            break
        kept.append(line)
        used += added
    kept.append(trunc_line)

    truncated_cnc = NeutralizeCncResult(
        text=cnc_result.text,
        quoted_body="\n".join(kept),
        cnc_tokens_neutralized=cnc_result.cnc_tokens_neutralized,
    )
    return render_released_document(
        mailbox_id=mailbox_id,
        authenticated_from=authenticated_from,
        hidden_chars_stripped=hidden_chars_stripped,
        cnc_result=truncated_cnc,
    )


def process_bundle(bundle_path: Path, *, paths: MailboxPaths) -> VerifyResult:
    """Run Passes 1-4 on a single quarantine/<id>.json bundle."""
    msg_id = validate_message_id(bundle_path.stem)
    staging_path: Path | None = None

    try:
        staging_path = safe_join(paths.staging_dir, f"{msg_id}.txt")
        assert_no_symlink_or_hardlink(bundle_path)
        raw_json = bundle_path.read_bytes().decode("utf-8", errors="strict")
        bundle = json.loads(raw_json)
        if not isinstance(bundle, dict) or bundle.get("id") != msg_id:
            raise MailboxError("ERR_INVALID_ID")

        auth_evidence = bundle.get("auth_evidence")
        if (
            not isinstance(auth_evidence, dict)
            or auth_evidence.get("dmarc") != "pass"
            or auth_evidence.get("dkim") != "pass"
            or auth_evidence.get("spf") != "pass"
        ):
            raise MailboxError("ERR_AUTH_TRIPLE_PASS")

        raw_from = bundle.get("authenticated_from")
        if not isinstance(raw_from, str) or not raw_from:
            raise MailboxError("ERR_SANITIZE_HEADER_MISSING")

        from_p1 = strip_hidden(raw_from)
        from_p2 = reencode_ascii(from_p1.text, max_line_bytes=256, max_bytes=256)

        raw_body = _compose_raw_body(bundle)
        body_p1 = strip_hidden(raw_body)
        body_p2 = reencode_ascii(body_p1.text, max_bytes=MAX_RELEASED_BYTES)
        body_p3 = neutralize_cnc(body_p2.text)

        document = _fit_cnc_to_budget(
            mailbox_id=msg_id,
            authenticated_from=from_p2.text,
            hidden_chars_stripped=from_p1.hidden_chars_stripped + body_p1.hidden_chars_stripped,
            cnc_result=body_p3,
        )
        atomic_write_text(staging_path, document, mode=0o600, encoding="ascii")
        result = verify_and_publish(msg_id, paths=paths)
    except UnicodeDecodeError:
        _safe_unlink(staging_path)
        rejected_path = write_rejection(msg_id, "ERR_SANITIZE_UTF8", paths=paths)
        result = VerifyResult(
            mailbox_id=msg_id,
            released=False,
            path=rejected_path,
            error="ERR_SANITIZE_UTF8",
        )
    except (json.JSONDecodeError, ValueError, TypeError):
        _safe_unlink(staging_path)
        rejected_path = write_rejection(msg_id, "ERR_INTERNAL", paths=paths)
        result = VerifyResult(
            mailbox_id=msg_id,
            released=False,
            path=rejected_path,
            error="ERR_INTERNAL",
        )
    except MailboxError as exc:
        _safe_unlink(staging_path)
        code = sanitize_error(exc.code)
        rejected_path = write_rejection(msg_id, code, paths=paths)
        result = VerifyResult(mailbox_id=msg_id, released=False, path=rejected_path, error=code)
    except OSError:
        _safe_unlink(staging_path)
        rejected_path = write_rejection(msg_id, "ERR_ATOMIC_WRITE", paths=paths)
        result = VerifyResult(
            mailbox_id=msg_id,
            released=False,
            path=rejected_path,
            error="ERR_ATOMIC_WRITE",
        )

    _mark_processed(msg_id, paths=paths)
    return result


def run_once(*, paths: MailboxPaths, target_id: str | None = None) -> list[VerifyResult]:
    """Process all unprocessed quarantine bundles once (or a single target_id)."""
    if target_id is not None:
        safe_id = validate_message_id(target_id)
        if _is_processed(safe_id, paths=paths):
            return []
        bundle_path = safe_join(paths.quarantine_dir, f"{safe_id}.json")
        if not bundle_path.exists() and not bundle_path.is_symlink():
            raise MailboxError("ERR_INVALID_ID")
        return [process_bundle(bundle_path, paths=paths)]

    results: list[VerifyResult] = []
    if not paths.quarantine_dir.is_dir():
        return results

    for entry in sorted(paths.quarantine_dir.iterdir()):
        if entry.name.startswith(".") or entry.suffix != ".json":
            continue
        try:
            safe_id = validate_message_id(entry.stem)
        except MailboxError:
            continue
        try:
            if _is_processed(safe_id, paths=paths):
                continue
            bundle_path = safe_join(paths.quarantine_dir, entry.name)
        except (MailboxError, OSError) as exc:
            code = sanitize_error(exc.code) if isinstance(exc, MailboxError) else "ERR_ATOMIC_WRITE"
            rejected_path = write_rejection(safe_id, code, paths=paths)
            _mark_processed(safe_id, paths=paths)
            results.append(
                VerifyResult(mailbox_id=safe_id, released=False, path=rejected_path, error=code)
            )
            continue
        results.append(process_bundle(bundle_path, paths=paths))
    return results


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for mailbox-sanitizer."""
    parser = argparse.ArgumentParser(description="Run mailbox sanitizer Passes 1-4.")
    parser.add_argument("--etc-dir", type=Path, default=MailboxPaths().etc_dir)
    parser.add_argument("--var-lib-dir", type=Path, default=MailboxPaths().var_lib_dir)
    parser.add_argument("--id", dest="target_id", default=None, help="Process a single message ID")
    args = parser.parse_args(argv)

    paths = MailboxPaths(etc_dir=args.etc_dir, var_lib_dir=args.var_lib_dir)
    try:
        results = run_once(paths=paths, target_id=args.target_id)
    except MailboxError as exc:
        print(f"error={sanitize_error(exc.code)}", file=sys.stderr)
        return 1
    except OSError:
        print("error=ERR_ATOMIC_WRITE", file=sys.stderr)
        return 1

    for res in results:
        status = "RELEASED" if res.released else f"REJECTED:{res.error}"
        print(f"{res.mailbox_id} {status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
