"""Normalize attacker-controlled strings before signature matching.

Order: repeated URL-decode -> HTML entity decode -> Unicode NFKC -> strip
nulls -> lowercase -> collapse whitespace. This resolves the double/triple
URL-encoded payloads used in Phase 2 back down to plaintext.
"""

from __future__ import annotations

import html
import re
import unicodedata
from urllib.parse import unquote

WHITESPACE_RE = re.compile(r"\s+")


def normalize(value: str, max_url_decode_passes: int = 3) -> str:
    """Return the normalized form of value."""
    for _ in range(max_url_decode_passes):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    value = html.unescape(value)
    value = unicodedata.normalize("NFKC", value)
    value = value.replace("\x00", "")
    value = value.lower()
    value = WHITESPACE_RE.sub(" ", value).strip()
    return value


def normalize_with_original(
    value: str, max_url_decode_passes: int = 3
) -> tuple[str, str]:
    """Return (normalized, original) for storing both in Alert.evidence."""
    return normalize(value, max_url_decode_passes), value
