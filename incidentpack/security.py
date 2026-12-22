"""Credential-pattern redaction shared by reports and operational logging."""

from __future__ import annotations

import re

_AUTHORIZATION = r"(?:http[-_ ]?)?(?:(?:proxy|x)[-_ ]?)?authorization"
_CREDENTIAL = (
    r"(?:azure_access_token|netbox_token|servicenow_(?:user|password)|"
    r"iosxe_(?:username|password|key_file|key_passphrase)|"
    r"password|passwd|(?:x[-_ ]?)?api[-_ ]?key|client[-_ ]?secret|secret|"
    r"(?:(?:access|refresh|auth|bearer|api|id)[-_ ]?)?token)"
)
_SECRET_KEY = re.compile(rf"(?:{_AUTHORIZATION}|{_CREDENTIAL})", re.I)
_SECRET_VALUE_PATTERNS = (
    # A value can start on the next line, span quotes or have folded parameters.
    # Stop at the next unindented diagnostic once the credential is consumed.
    re.compile(
        rf"""(?is)(\b{_AUTHORIZATION}["']?\s*[:=]\s*)"""
        r"(?:(?:basic|bearer|token|api[-_]?key|digest|negotiate|ntlm|oauth)\s+)?"
        r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')?"""
        # Continue after a comma or backslash, or onto an indented line.
        r"[^\r\n]*(?:(?:(?<=[,\\])(?:\r\n?|\n)|(?:\r\n?|\n)[ \t])[^\r\n]*)*"
    ),
    re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+\-/=]{16,}"),
    re.compile(
        rf"""(?i)(\b{_CREDENTIAL}["']?\s*[:=]\s*)"""
        r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&]+)"""
    ),
)


def is_secret_key(key: str) -> bool:
    return _SECRET_KEY.fullmatch(key.strip()) is not None


def redact_secret_text(value: str) -> str:
    """Redact recognizable credential patterns while preserving surrounding diagnostics."""
    redacted = value
    for pattern in _SECRET_VALUE_PATTERNS:
        redacted = pattern.sub(lambda match: f"{match.group(1)}[REDACTED]", redacted)
    return redacted
