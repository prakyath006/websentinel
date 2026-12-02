"""Aggregate stats for the dashboard Overview page."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from detector.api.deps import get_config, get_db
from detector.api.schemas import StatsOut, TimeBucket, TopIp
from detector.db.models import Alert, Incident, RequestEvent

router = APIRouter(prefix="/api/stats", tags=["stats"])


@router.get("", response_model=StatsOut)
def get_stats(
    session: Annotated[Session, Depends(get_db)],
    config: Annotated[dict, Depends(get_config)],
) -> StatsOut:
    """Incident counts by severity; alert counts by OWASP category, by top IP,
    and bucketed over time (bucket size from config, default 5 minutes)."""
    by_severity = dict(Counter(i.severity for i in session.query(Incident).all()))

    alert_rows = (
        session.query(Alert.owasp_category, RequestEvent.source_ip, RequestEvent.time)
        .join(RequestEvent, Alert.request_event_id == RequestEvent.id)
        .all()
    )
    by_owasp_category = dict(Counter(row[0] for row in alert_rows))

    ip_counts = Counter(row[1] for row in alert_rows)
    top_limit = config["api"]["top_ips_limit"]
    top_source_ips = [
        TopIp(source_ip=ip, alert_count=count)
        for ip, count in ip_counts.most_common(top_limit)
    ]

    bucket_seconds = config["api"]["stats_bucket_minutes"] * 60
    bucket_counts: Counter[float] = Counter()
    for _, _, time in alert_rows:
        epoch = time.replace(tzinfo=time.tzinfo or UTC).timestamp()
        bucket_counts[epoch // bucket_seconds * bucket_seconds] += 1
    alerts_over_time = [
        TimeBucket(bucket_start=datetime.fromtimestamp(epoch, tz=UTC), count=count)
        for epoch, count in sorted(bucket_counts.items())
    ]

    return StatsOut(
        by_severity=by_severity,
        by_owasp_category=by_owasp_category,
        top_source_ips=top_source_ips,
        alerts_over_time=alerts_over_time,
    )
