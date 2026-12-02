"""Generate a Markdown (or HTML) incident report from real DB data."""

from __future__ import annotations

import markdown as md_lib
from sqlalchemy.orm import Session

from detector.db.models import Alert, Incident, RequestEvent

IMPACT_BY_SEVERITY = {
    "critical": (
        "Exploitation attempted with a server success response; "
        "investigate for data exposure or unauthorized access."
    ),
    "high": (
        "Exploitation attempted with a server success response; "
        "investigate for data exposure or unauthorized access."
    ),
    "medium": "Exploitation attempted but received no successful response; monitor for escalation.",
    "low": "Reconnaissance only; no exploitation observed.",
}

REMEDIATION_BY_OWASP = {
    "A01:2021 - Broken Access Control": (
        "Enforce server-side authorization checks on every request (never trust "
        "client-side checks alone), deny by default, and verify object-level "
        "ownership before returning or modifying any resource."
    ),
    "A03:2021 - Injection": (
        "Use parameterized queries/prepared statements for all database access, "
        "context-aware output encoding to prevent XSS, and strict allow-list "
        "input validation; never build commands or queries via string concatenation."
    ),
    "A05:2021 - Security Misconfiguration": (
        "Disable directory listing and verbose error pages in production, remove "
        "or restrict access to backup/config/VCS files, and set standard security "
        "headers (CSP, HSTS, X-Frame-Options)."
    ),
    "A06:2021 - Vulnerable and Outdated Components": (
        "Keep the web server, framework, and dependencies patched and on "
        "supported versions; remove components with known CVEs."
    ),
    "A07:2021 - Identification and Authentication Failures": (
        "Add rate limiting and account lockout/backoff on login, require strong "
        "passwords, and monitor for repeated-failure patterns from a single source."
    ),
}


def _owasp_mitre_pairs(alerts: list[Alert]) -> list[tuple[str, str, int]]:
    counts: dict[tuple[str, str], int] = {}
    for a in alerts:
        key = (a.owasp_category, a.mitre_technique)
        counts[key] = counts.get(key, 0) + 1
    return sorted(((o, m, c) for (o, m), c in counts.items()), key=lambda r: -r[2])


def _markdown_report(
    incident: Incident, alerts_with_events: list[tuple[Alert, RequestEvent]]
) -> str:
    lines: list[str] = []
    lines.append(f"# Incident Report — {incident.source_ip}")
    lines.append("")

    lines.append("## Summary")
    lines.append(f"- **Source IP:** {incident.source_ip}")
    lines.append(
        f"- **Time window:** {incident.first_seen.isoformat()} .. {incident.last_seen.isoformat()}"
    )
    lines.append(f"- **Severity:** {incident.severity.upper()}")
    lines.append(f"- **Severity reason:** {incident.severity_reason}")
    lines.append(f"- **Status:** {incident.status}")
    lines.append(f"- **Alert count:** {len(alerts_with_events)}")
    lines.append(f"- **Attack stages:** {', '.join(incident.attack_stages) or 'none'}")
    lines.append("")

    lines.append("## Timeline")
    for alert, event in alerts_with_events:
        lines.append(
            f"- `{event.time.isoformat()}` **{alert.rule_name}** "
            f"({alert.detector_type}, stage={alert.stage or 'unclassified'}) "
            f"— {event.method} {event.uri} -> {event.status}"
        )
    lines.append("")

    lines.append("## Evidence")
    for alert, event in alerts_with_events:
        lines.append(f"### Alert #{alert.id} — {alert.rule_name}")
        lines.append(f"- Request: `{event.method} {event.uri}` -> {event.status}")
        if isinstance(alert.evidence, dict) and "original_value" in alert.evidence:
            lines.append(f"- Field: `{alert.evidence.get('field')}`")
            lines.append(f"- Original value: `{alert.evidence['original_value']}`")
            lines.append(f"- Normalized value: `{alert.evidence['normalized_value']}`")
        else:
            lines.append(f"- Evidence: `{alert.evidence}`")
        if event.request_body_redacted:
            lines.append(f"- Request body (redacted): `{event.request_body_redacted}`")
        lines.append("")

    lines.append("## OWASP / MITRE Mapping")
    lines.append("| OWASP Category | MITRE Technique | Alert Count |")
    lines.append("|---|---|---|")
    for owasp, mitre, count in _owasp_mitre_pairs([a for a, _ in alerts_with_events]):
        lines.append(f"| {owasp} | {mitre} | {count} |")
    lines.append("")

    lines.append("## Likely Impact")
    lines.append(IMPACT_BY_SEVERITY.get(incident.severity, "Severity unclassified."))
    lines.append("")

    lines.append("## Recommended Remediation")
    for category in incident.owasp_categories:
        remediation = REMEDIATION_BY_OWASP.get(category)
        if remediation:
            lines.append(f"**{category}:** {remediation}")
            lines.append("")

    return "\n".join(lines)


def build_report(session: Session, incident_id: int, fmt: str = "md") -> str:
    """Return the incident report as Markdown ("md") or HTML ("html")."""
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise ValueError(f"no incident with id {incident_id}")

    alerts_with_events = (
        session.query(Alert, RequestEvent)
        .join(RequestEvent, Alert.request_event_id == RequestEvent.id)
        .filter(Alert.incident_id == incident_id)
        .order_by(RequestEvent.time)
        .all()
    )

    report_md = _markdown_report(incident, alerts_with_events)
    if fmt == "html":
        body = md_lib.markdown(report_md, extensions=["tables"])
        return f"<!doctype html><html><head><meta charset='utf-8'></head><body>{body}</body></html>"
    return report_md
