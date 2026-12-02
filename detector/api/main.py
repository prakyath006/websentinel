"""WebSentinel API: FastAPI app serving incidents, alerts, stats, rules, ingest, reports."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from detector.api.deps import get_config
from detector.api.routers import alerts, evaluation, incidents, ingest, rules, stats

app = FastAPI(title="WebSentinel API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_config()["api"]["cors_origins"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(incidents.router)
app.include_router(alerts.router)
app.include_router(stats.router)
app.include_router(rules.router)
app.include_router(ingest.router)
app.include_router(evaluation.router)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
