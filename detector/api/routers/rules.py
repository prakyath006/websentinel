"""List currently loaded signature rules, read live from the YAML files."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from detector.api.deps import get_config
from detector.api.schemas import RuleOut
from detector.engines.signature import load_rules

router = APIRouter(prefix="/api/rules", tags=["rules"])


@router.get("", response_model=list[RuleOut])
def list_rules(config: Annotated[dict, Depends(get_config)]) -> list[RuleOut]:
    """Re-reads detector/rules/*.yaml on every call: always reflects the live files."""
    rules = load_rules(config["paths"]["rules_dir"])
    return [
        RuleOut(
            id=r.id,
            name=r.name,
            owasp_category=r.owasp_category,
            mitre_technique=r.mitre_technique,
            severity=r.severity,
        )
        for r in rules
    ]
