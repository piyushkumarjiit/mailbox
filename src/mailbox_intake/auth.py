"""Exact @gmail.com allowlist, Gmail trace boundary, and RFC 8601 triple-pass auth."""

from __future__ import annotations

import re
from dataclasses import dataclass
from email.parser import BytesHeaderParser
from email.policy import default as email_default_policy
from pathlib import Path

from mailbox_intake.errors import MailboxError

MAX_ALLOWLIST_ENTRIES = 40
GMAIL_DOMAIN = "gmail.com"
MX_GOOGLE_COM = "mx.google.com"

_TRACE_STOP_HEADERS = frozenset({"dkim-signature", "from", "subject", "date", "message-id"})
_PRECEDENCE_REJECT = frozenset({"bulk", "list", "junk"})
_GOOGLE_2002_RE = re.compile(r"2002:[0-9a-f:]+", re.IGNORECASE)


@dataclass(frozen=True)
class AuthResult:
    """Verified sender and domain-only authentication evidence."""

    authenticated_from: str
    auth_evidence: dict[str, str]


def _is_valid_gmail_address(local: str, domain: str) -> bool:
    """Return True if local@domain is an ASCII @gmail.com address."""
    if not local or not domain:
        return False
    if not local.isascii() or not domain.isascii():
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in local):
        return False
    return domain.lower() == GMAIL_DOMAIN


def parse_allowlist(text: str) -> frozenset[str]:
    """Parse allowlist text into canonical exact @gmail.com addresses (<= 40)."""
    entries: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.count("@") != 1:
            raise MailboxError("ERR_AUTH_ALLOWLIST")
        local, domain = line.split("@", 1)
        if not _is_valid_gmail_address(local, domain):
            raise MailboxError("ERR_AUTH_ALLOWLIST")
        entries.add(f"{local}@{GMAIL_DOMAIN}")
        if len(entries) > MAX_ALLOWLIST_ENTRIES:
            raise MailboxError("ERR_AUTH_ALLOWLIST")
    return frozenset(entries)


def load_allowlist(path: Path | str) -> frozenset[str]:
    """Load and validate an allowlist file from disk."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise MailboxError("ERR_AUTH_ALLOWLIST") from exc
    return parse_allowlist(text)


def _strip_rfc5322_comments(text: str) -> str:
    """Strip nested RFC 5322 (...) comments while respecting quoted strings."""
    out: list[str] = []
    depth = 0
    in_quotes = False
    escape = False
    for ch in text:
        if in_quotes:
            if depth == 0:
                out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_quotes = False
        elif depth > 0:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    out.append(" ")
        else:
            if ch == "(":
                depth = 1
            elif ch == '"':
                in_quotes = True
                out.append(ch)
            else:
                out.append(ch)
    if depth != 0 or in_quotes:
        raise MailboxError("ERR_AUTH_TRIPLE_PASS")
    return "".join(out)


def _split_unquoted(text: str, sep: str) -> list[str]:
    """Split text on sep outside double-quoted strings."""
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escape = False
    for ch in text:
        if in_quotes:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_quotes = False
        else:
            if ch == '"':
                in_quotes = True
                buf.append(ch)
            elif ch == sep:
                parts.append("".join(buf))
                buf.clear()
            else:
                buf.append(ch)
    parts.append("".join(buf))
    return parts


def _tokenize_clause(clause: str) -> list[str]:
    """Split a single RFC 8601 clause on whitespace outside double quotes."""
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escape = False
    for ch in clause:
        if in_quotes:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_quotes = False
        elif ch == '"':
            in_quotes = True
            buf.append(ch)
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf.clear()
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _extract_authserv_id(raw_value: str) -> str:
    """Return the lowercased authserv-id from an Authentication-Results header."""
    cleaned = _strip_rfc5322_comments(raw_value)
    parts = _split_unquoted(cleaned, ";")
    prefix_tokens = parts[0].strip().split()
    if not prefix_tokens:
        return ""
    if len(prefix_tokens) > 2 or (len(prefix_tokens) == 2 and not prefix_tokens[1].isdigit()):
        return ""
    return _unquote(prefix_tokens[0]).lower()


def _parse_ar_clauses(raw_value: str) -> list[tuple[str, str, dict[str, str]]]:
    """Parse semicolon-separated RFC 8601 clauses into (method, result, props)."""
    cleaned = _strip_rfc5322_comments(raw_value)
    parts = _split_unquoted(cleaned, ";")
    clauses: list[tuple[str, str, dict[str, str]]] = []
    for raw_clause in parts[1:]:
        clause = raw_clause.strip()
        if not clause or clause.lower() == "none":
            continue
        tokens = _tokenize_clause(clause)
        if not tokens or "=" not in tokens[0]:
            raise MailboxError("ERR_AUTH_TRIPLE_PASS")
        method_spec, result = tokens[0].split("=", 1)
        method = method_spec.split("/", 1)[0].strip().lower()
        result_val = _unquote(result.strip()).lower()
        if not method or not result_val:
            raise MailboxError("ERR_AUTH_TRIPLE_PASS")
        props: dict[str, str] = {}
        for tok in tokens[1:]:
            if "=" not in tok:
                continue
            key, val = tok.split("=", 1)
            props[key.strip().lower()] = _unquote(val.strip())
        clauses.append((method, result_val, props))
    return clauses


def _unfold_headers(raw_headers: bytes) -> list[tuple[str, str]]:
    """Unfold raw RFC 5322 header bytes in top-down order."""
    text = raw_headers.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
    headers: list[tuple[str, str]] = []
    for line in text.split("\n"):
        if line == "":
            break
        if line[0] in (" ", "\t"):
            if not headers:
                raise MailboxError("ERR_AUTH_TRACE_BOUNDARY")
            name, prev = headers[-1]
            headers[-1] = (name, f"{prev} {line.lstrip(' \t')}")
        else:
            if ":" not in line:
                raise MailboxError("ERR_AUTH_TRACE_BOUNDARY")
            name, val = line.split(":", 1)
            if not name or any(ord(ch) < 33 or ord(ch) > 126 for ch in name):
                raise MailboxError("ERR_AUTH_TRACE_BOUNDARY")
            headers.append((name, val.strip()))
    return headers


def _is_google_received(value: str) -> bool:
    """Return True if Received header's `by` host is mx.google.com or 2002:..."""
    try:
        uncommented = _strip_rfc5322_comments(value)
    except MailboxError:
        return False
    pre_semicolon = _split_unquoted(uncommented, ";")[0]
    tokens = _tokenize_clause(pre_semicolon)
    if len(tokens) >= 2 and tokens[0].lower() == "by":
        raw_host = tokens[1]
    elif len(tokens) >= 4 and tokens[0].lower() == "from" and tokens[2].lower() == "by":
        raw_host = tokens[3]
    else:
        return False
    host = raw_host.strip("[]").rstrip(".").lower()
    return host == MX_GOOGLE_COM or bool(_GOOGLE_2002_RE.fullmatch(host))


def _check_loop_and_auto(headers: list[tuple[str, str]]) -> None:
    """Reject auto-submitted, null Return-Path, delivery reports, and bulk precedence."""
    for name, val in headers:
        lname = name.lower()
        if lname == "auto-submitted" and val.strip().lower() != "no":
            raise MailboxError("ERR_AUTH_AUTO_SUBMITTED")
        if lname == "return-path" and val.strip() in ("", "<>"):
            raise MailboxError("ERR_AUTH_AUTO_SUBMITTED")
        if lname == "content-type":
            lval = val.lower()
            if "multipart/report" in lval or "delivery-status" in lval:
                raise MailboxError("ERR_AUTH_AUTO_SUBMITTED")
        if lname == "precedence" and val.strip().lower() in _PRECEDENCE_REJECT:
            raise MailboxError("ERR_AUTH_AUTO_SUBMITTED")


def _extract_verified_from(raw_headers: bytes, allowlist: frozenset[str]) -> str:
    """Parse exactly one @gmail.com From mailbox and check exact allowlist."""
    msg = BytesHeaderParser(policy=email_default_policy).parsebytes(raw_headers)
    from_headers = msg.get_all("from", [])
    if len(from_headers) != 1:
        raise MailboxError("ERR_AUTH_HEADER_COUNT")
    hdr = from_headers[0]
    if getattr(hdr, "defects", ()):
        raise MailboxError("ERR_AUTH_ALLOWLIST")
    groups = getattr(hdr, "groups", ())
    addresses = getattr(hdr, "addresses", ())
    if len(groups) != 1 or groups[0].display_name is not None or len(addresses) != 1:
        raise MailboxError("ERR_AUTH_ALLOWLIST")
    addr = addresses[0]
    if not _is_valid_gmail_address(addr.username, addr.domain):
        raise MailboxError("ERR_AUTH_ALLOWLIST")
    canonical = f"{addr.username}@{GMAIL_DOMAIN}"
    if canonical not in allowlist:
        raise MailboxError("ERR_AUTH_ALLOWLIST")
    return canonical


def _verify_triple_pass(ar_value: str) -> dict[str, str]:
    """Verify dmarc=pass, aligned dkim=pass, and aligned spf=pass for gmail.com."""
    clauses = _parse_ar_clauses(ar_value)
    dmarc_ok = any(
        m == "dmarc" and r == "pass" and p.get("header.from", "").lower() == GMAIL_DOMAIN
        for m, r, p in clauses
    )
    dkim_ok = False
    for m, r, p in clauses:
        if m != "dkim" or r != "pass":
            continue
        if "header.d" in p:
            if p["header.d"].lower() == GMAIL_DOMAIN:
                dkim_ok = True
                break
        elif "header.i" in p and "@" in p["header.i"]:
            if p["header.i"].rsplit("@", 1)[1].lower() == GMAIL_DOMAIN:
                dkim_ok = True
                break
    spf_ok = False
    for m, r, p in clauses:
        if m != "spf" or r != "pass":
            continue
        mf = p.get("smtp.mailfrom", "")
        if mf and mf != "<>" and "@" in mf:
            local_mf, dom_mf = mf.rsplit("@", 1)
            if local_mf and dom_mf.lower() == GMAIL_DOMAIN:
                spf_ok = True
                break
    if not (dmarc_ok and dkim_ok and spf_ok):
        raise MailboxError("ERR_AUTH_TRIPLE_PASS")
    return {
        "authserv_id": MX_GOOGLE_COM,
        "dmarc": "pass",
        "dmarc_header_from": GMAIL_DOMAIN,
        "dkim": "pass",
        "dkim_domain": GMAIL_DOMAIN,
        "spf": "pass",
        "spf_domain": GMAIL_DOMAIN,
    }


def authenticate_headers(raw_headers: bytes, allowlist: frozenset[str]) -> AuthResult:
    """Run Stage 1 allowlist, loop filter, trace boundary, and triple-pass auth."""
    headers = _unfold_headers(raw_headers)
    _check_loop_and_auto(headers)
    sender = _extract_verified_from(raw_headers, allowlist)

    mx_ar_values: list[str] = []
    for name, val in headers:
        lname = name.lower()
        if lname in _TRACE_STOP_HEADERS:
            break
        if lname == "received" and not _is_google_received(val):
            break
        if lname == "authentication-results":
            try:
                authserv = _extract_authserv_id(val)
            except MailboxError:
                continue
            if authserv == MX_GOOGLE_COM:
                mx_ar_values.append(val)

    if len(mx_ar_values) == 0:
        raise MailboxError("ERR_AUTH_TRACE_BOUNDARY")
    if len(mx_ar_values) > 1:
        raise MailboxError("ERR_AUTH_HEADER_COUNT")

    evidence = _verify_triple_pass(mx_ar_values[0])
    return AuthResult(authenticated_from=sender, auth_evidence=evidence)
