"""Shared FastAPI dependencies: config and a DB session per request."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from detector.config import load_config
from detector.db.session import get_engine, get_session, init_db

_engine: Engine | None = None


def get_config() -> dict[str, Any]:
    """Re-read config.yaml on every call, same as the rest of the detector."""
    return load_config()


def _engine_for(config: dict[str, Any]) -> Engine:
    global _engine
    if _engine is None:
        _engine = get_engine(config["paths"]["db_file"])
        init_db(_engine)
    return _engine


def get_db() -> Generator[Session, None, None]:
    """Yield a request-scoped SQLAlchemy session against the real detector DB."""
    config = get_config()
    session = get_session(_engine_for(config))
    try:
        yield session
    finally:
        session.close()
