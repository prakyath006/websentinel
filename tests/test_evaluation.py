"""Evaluation computations against the real existing DB (same convention as test_api.py)."""

from __future__ import annotations

from detector.config import load_config
from detector.db.session import get_engine, get_session
from detector.evaluation import compute_evaluation

CONFIG = load_config()


def _session():
    engine = get_engine(CONFIG["paths"]["db_file"])
    return get_session(engine)


def test_compute_evaluation_structure() -> None:
    result = compute_evaluation(_session(), CONFIG)
    for key in (
        "per_rule",
        "overall",
        "incident_level",
        "false_positives",
        "false_negatives",
        "counts",
    ):
        assert key in result


def test_overall_precision_is_perfect_against_real_benign_traffic() -> None:
    # No rule has ever fired on real Phase 1 benign traffic (verified fresh in Phase 3 and again here).
    result = compute_evaluation(_session(), CONFIG)
    assert result["overall"]["fp"] == 0
    assert result["overall"]["precision"] == 1.0


def test_all_five_attack_types_tagged_with_expected_owasp_category() -> None:
    result = compute_evaluation(_session(), CONFIG)
    by_type = {row["attack_type"]: row for row in result["incident_level"]}
    for attack_type in [
        "scan",
        "dir_enum",
        "sqli",
        "bruteforce_login",
        "manual_payloads",
    ]:
        assert by_type[attack_type]["correct"] is True, by_type[attack_type]


def test_counts_sum_matches_total_events() -> None:
    result = compute_evaluation(_session(), CONFIG)
    from detector.db.models import RequestEvent

    total = _session().query(RequestEvent).count()
    assert (
        result["counts"]["attack_events"]
        + result["counts"]["benign_events"]
        + result["counts"]["excluded_events"]
        == total
    )
