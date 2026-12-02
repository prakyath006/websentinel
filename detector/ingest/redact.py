"""Mask sensitive field values before anything is written to the database."""

from __future__ import annotations

from typing import Any

MASK = "***REDACTED***"
SENSITIVE_SUBSTRINGS = ("password", "pass", "pwd", "token", "secret", "authorization")


def is_sensitive_field(name: str) -> bool:
    """True if name (case-insensitive) contains a sensitive substring, e.g. passwordRepeat."""
    lower = name.lower()
    return any(s in lower for s in SENSITIVE_SUBSTRINGS)


def redact(value: Any) -> Any:
    """Recursively mask sensitive dict keys in value. Leaves other data untouched."""
    if isinstance(value, dict):
        return {
            k: (MASK if is_sensitive_field(str(k)) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value
