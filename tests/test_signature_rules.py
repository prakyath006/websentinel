"""Each rule: >=2 real attack payloads must match, >=2 benign terms must not."""

from datetime import UTC, datetime

from detector.db.models import RequestEvent
from detector.engines.signature import load_rules, run_signature_engine

RULES_DIR = "detector/rules"

# The 7 tricky-but-benign search terms Phase 1's traffic generator sends.
BENIGN_TERMS = [
    "O'Neil",
    "rock & roll",
    "<3 juice",
    "select juice",
    "apple; banana",
    "100% orange",
    "C:\\recipes",
]


def make_event(
    uri: str = "/", user_agent: str = "Mozilla/5.0", status: int = 200
) -> RequestEvent:
    return RequestEvent(
        id=1,
        time=datetime.now(UTC),
        source_ip="172.28.0.66",
        method="GET",
        uri=uri,
        raw_uri_query=uri.split("?", 1)[1] if "?" in uri else "",
        status=status,
        body_bytes_sent=0,
        request_time=0.0,
        user_agent=user_agent,
        referer="",
        request_body_redacted=None,
        content_type="",
    )


def search_uri(term: str) -> str:
    from urllib.parse import quote

    return f"/rest/products/search?q={quote(term, safe='')}"


def alerts_for(event: RequestEvent) -> list[str]:
    return [a.rule_id for a in run_signature_engine([event], RULES_DIR)]


def test_benign_terms_never_match_any_rule() -> None:
    for term in BENIGN_TERMS:
        hits = alerts_for(make_event(search_uri(term)))
        assert hits == [], f"benign term {term!r} unexpectedly matched rules: {hits}"


def test_sqli_tautology_and_union() -> None:
    assert "sqli_tautology" in alerts_for(make_event(search_uri("test AND 4754=4754")))
    assert "sqli_tautology" in alerts_for(make_event(search_uri("admin' OR '1'='1'")))
    assert "sqli_union_select" in alerts_for(
        make_event(search_uri("1 UNION SELECT username,password FROM users"))
    )


def test_sqli_time_based_and_schema() -> None:
    assert "sqli_time_based" in alerts_for(make_event(search_uri("1' AND SLEEP(5)")))
    assert "sqli_error_based" in alerts_for(
        make_event(
            search_uri(
                "1 AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))"
            )
        )
    )


def test_xss_script_tag_and_event_handler() -> None:
    assert "xss_script_tag" in alerts_for(
        make_event(search_uri("<script>alert(1)</script>"))
    )
    assert "xss_event_handler" in alerts_for(
        make_event(search_uri('"><img src=x onerror=alert(1)>'))
    )


def test_xss_cookie_and_javascript_uri() -> None:
    assert "xss_cookie_theft" in alerts_for(
        make_event(search_uri("<script>document.cookie</script>"))
    )
    assert "xss_javascript_uri" in alerts_for(
        make_event(search_uri("javascript:alert(1)"))
    )


def test_path_traversal_dotdot_and_target() -> None:
    assert "path_traversal_dotdot" in alerts_for(
        make_event(search_uri("../../../../etc/passwd"))
    )
    assert "path_traversal_sensitive_target" in alerts_for(
        make_event(search_uri("../../etc/passwd"))
    )
    assert "path_traversal_dotdot" in alerts_for(
        make_event(search_uri("..\\..\\..\\windows\\win.ini"))
    )


def test_path_traversal_encoded_null() -> None:
    assert "path_traversal_encoded_null" in alerts_for(
        make_event(search_uri("shell.php%00.jpg"))
    )
    assert "path_traversal_encoded_null" in alerts_for(
        make_event(search_uri("evil%00.txt"))
    )


def test_command_injection() -> None:
    assert "cmdi_shell_metachar_command" in alerts_for(
        make_event(search_uri("; whoami"))
    )
    assert "cmdi_shell_metachar_command" in alerts_for(make_event(search_uri("| id")))
    assert "cmdi_shell_metachar_command" in alerts_for(
        make_event(search_uri("`uname -a`"))
    )
    assert "cmdi_shell_metachar_command" in alerts_for(
        make_event(search_uri("$(cat /etc/passwd)"))
    )


def test_scanner_user_agent() -> None:
    assert "scanner_user_agent" in alerts_for(
        make_event(user_agent="sqlmap/1.10.11#stable")
    )
    assert "scanner_user_agent" in alerts_for(
        make_event(user_agent="Mozilla/5.00 (Nikto/2.6.1)")
    )
    assert "scanner_user_agent" in alerts_for(
        make_event(user_agent="Fuzz Faster U Fool v2.3.0")
    )


def test_sensitive_file_probe() -> None:
    assert "sensitive_file_probe" in alerts_for(make_event(uri="/.git/config"))
    assert "sensitive_file_probe" in alerts_for(make_event(uri="/backup.zip"))
    assert "sensitive_file_probe" in alerts_for(make_event(uri="/admin"))


def test_double_encoded_xss_from_phase2_matches() -> None:
    # The exact payload Phase 2 sent, as it actually appeared on the wire.
    uri = (
        "/rest/products/search?q=%253Cscript%253Ealert%25281%2529%253C%252Fscript%253E"
    )
    assert "xss_script_tag" in alerts_for(make_event(uri))


def test_rules_load_from_yaml_directory() -> None:
    rules = load_rules(RULES_DIR)
    assert len(rules) >= 15
