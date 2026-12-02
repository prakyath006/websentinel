"""Read-only endpoint exposing the same evaluation data as scripts/evaluate.py."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from detector.api.deps import get_config, get_db
from detector.evaluation import compute_evaluation

router = APIRouter(prefix="/api/evaluation", tags=["evaluation"])


@router.get("")
def get_evaluation(
    session: Annotated[Session, Depends(get_db)],
    config: Annotated[dict, Depends(get_config)],
) -> dict[str, Any]:
    """Computed fresh on every call - always reflects the current real DB."""
    return compute_evaluation(session, config)
