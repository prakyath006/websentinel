"""Each rule type maps to the correct attack stage via the config-driven mapping."""

from detector.config import load_config
from detector.correlation.stages import stage_for_rule

CONFIG = load_config()


def test_recon_rules() -> None:
    for rule_id in [
        "scanner_user_agent",
        "sensitive_file_probe",
        "behavioral_dir_enumeration",
        "behavioral_request_rate_anomaly",
    ]:
        assert stage_for_rule(rule_id, CONFIG) == "recon"


def test_exploitation_attempt_rules() -> None:
    for rule_id in [
        "sqli_tautology",
        "sqli_union_select",
        "xss_script_tag",
        "path_traversal_dotdot",
        "cmdi_shell_metachar_command",
        "shellshock_ua_probe",
        "behavioral_login_bruteforce",
    ]:
        assert stage_for_rule(rule_id, CONFIG) == "exploitation_attempt"


def test_unknown_rule_has_no_stage() -> None:
    assert stage_for_rule("some_future_rule", CONFIG) is None
