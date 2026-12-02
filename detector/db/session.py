"""Engine/session helpers for the SQLite database."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from detector.db.models import Base

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def get_engine(db_file: str) -> Engine:
    """Create the SQLAlchemy engine for the SQLite file at db_file (repo-relative)."""
    path = REPO_ROOT / db_file
    path.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(f"sqlite:///{path}")


def init_db(engine: Engine) -> None:
    """Create all tables if they don't exist yet."""
    Base.metadata.create_all(engine)


def get_session(engine: Engine) -> Session:
    """Create a new session bound to engine."""
    return sessionmaker(bind=engine)()
