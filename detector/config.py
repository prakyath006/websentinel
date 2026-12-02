"""Loads detector/config.yaml. Re-read on each call: no caching, so edits apply on the next run."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Parse the YAML config file into a plain dict."""
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)
