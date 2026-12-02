"""Shared lab-only target check for the Python attack scripts."""

from __future__ import annotations

import os
from urllib.parse import urlparse

ALLOWED_HOSTS = {"nginx"}


def target_url() -> str:
    """Return TARGET_URL, refusing to run against anything but the lab nginx host."""
    target = os.environ.get("TARGET_URL", "http://nginx")
    if urlparse(target).hostname not in ALLOWED_HOSTS:
        raise SystemExit(f"Refusing to run: {target!r} is not the lab nginx host")
    return target
