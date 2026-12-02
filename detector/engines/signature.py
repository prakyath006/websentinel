"""Signature-based detection: regex rules loaded fresh from YAML on every run."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from detector.db.models import Alert, RequestEvent
from detector.normalize.url import normalize_with_original


@dataclass
class CompiledRule:
    id: str
    name: str
    owasp_category: str
    mitre_technique: str
    severity: str
    detector_type: str
    fields: list[str]
    patterns: list[re.Pattern[str]]


def load_rules(rules_dir: str | Path) -> list[CompiledRule]:
    """Read every *.yaml file in rules_dir and compile its patterns.

    Called fresh each run (no caching), so editing or adding a YAML file takes
    effect on the next run without any code change.
    """
    rules: list[CompiledRule] = []
    for path in sorted(Path(rules_dir).glob("*.yaml")):
        entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        for entry in entries:
            rules.append(
                CompiledRule(
                    id=entry["id"],
                    name=entry["name"],
                    owasp_category=entry["owasp_category"],
                    mitre_technique=entry["mitre_technique"],
                    severity=entry["severity"],
                    detector_type="signature",
                    fields=entry["fields"],
                    patterns=[re.compile(p) for p in entry["patterns"]],
                )
            )
    return rules


def _field_values(event: RequestEvent, field: str) -> list[str]:
    """Extract the candidate strings for one rule field from an event."""
    if field == "uri":
        return [event.uri]
    if field == "user_agent":
        return [event.user_agent or ""]
    if field == "params":
        from urllib.parse import parse_qs

        values: list[str] = []
        for vs in parse_qs(event.raw_uri_query, keep_blank_values=True).values():
            values.extend(vs)
        return values
    if field == "body":
        return _flatten_strings(event.request_body_redacted)
    return []


def _flatten_strings(value: Any) -> list[str]:
    """Collect every leaf string in a parsed body (dict/list/str/other)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for v in value.values():
            out.extend(_flatten_strings(v))
        return out
    if isinstance(value, list):
        out = []
        for v in value:
            out.extend(_flatten_strings(v))
        return out
    return []


def _match_rule(
    rule: CompiledRule, event: RequestEvent, max_url_decode_passes: int
) -> dict | None:
    """Return match evidence (first hit) if any pattern matches any field value."""
    for field in rule.fields:
        for raw_value in _field_values(event, field):
            if not raw_value:
                continue
            normalized, original = normalize_with_original(
                raw_value, max_url_decode_passes
            )
            for pattern in rule.patterns:
                # Normalized first (resolves multi-layer encoding); fall back to the
                # original, since normalization (e.g. null-byte stripping) can erase
                # the exact signal a pattern like an encoded null byte looks for.
                target = normalized if pattern.search(normalized) else None
                if target is None and pattern.search(original):
                    target = original
                if target is not None:
                    return {
                        "field": field,
                        "pattern": pattern.pattern,
                        "normalized_value": normalized,
                        "original_value": original,
                    }
    return None


def run_signature_engine(
    events: list[RequestEvent],
    rules_dir: str | Path,
    max_url_decode_passes: int = 3,
    allowlist_config: dict[str, Any] | None = None,
) -> list[Alert]:
    """Run every loaded rule against every event, returning new (unflushed) Alerts.

    allowlist_config, if given, is the full detector config dict: events matching
    its allowlist (Task 7) are dropped before any rule runs against them.
    """
    if allowlist_config is not None:
        from detector.allowlist import filter_allowlisted

        events = filter_allowlisted(events, allowlist_config)
    rules = load_rules(rules_dir)
    alerts: list[Alert] = []
    for event in events:
        for rule in rules:
            evidence = _match_rule(rule, event, max_url_decode_passes)
            if evidence is None:
                continue
            alerts.append(
                Alert(
                    request_event_id=event.id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    owasp_category=rule.owasp_category,
                    mitre_technique=rule.mitre_technique,
                    severity=rule.severity,
                    detector_type=rule.detector_type,
                    evidence=evidence,
                )
            )
    return alerts
