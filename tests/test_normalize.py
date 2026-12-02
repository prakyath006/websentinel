"""Tests for detector.normalize.url.normalize."""

from detector.normalize.url import normalize


def test_single_encoding_decodes() -> None:
    assert normalize("%3Cscript%3E") == "<script>"


def test_double_encoding_decodes() -> None:
    # The exact double-encoded XSS payload sent by Phase 2's manual_payloads.py.
    payload = "%253Cscript%253Ealert%25281%2529%253C%252Fscript%253E"
    assert normalize(payload) == "<script>alert(1)</script>"


def test_triple_encoding_decodes_within_max_passes() -> None:
    payload = "%25253Cscript%25253E"
    assert normalize(payload, max_url_decode_passes=3) == "<script>"


def test_decode_stops_early_when_unchanged() -> None:
    # No percent-encoding at all: normalize must not error or loop forever.
    assert normalize("plain text") == "plain text"


def test_html_entity_decode() -> None:
    assert normalize("&lt;script&gt;") == "<script>"


def test_null_byte_stripped() -> None:
    assert normalize("evil\x00.php") == "evil.php"


def test_lowercase_and_whitespace_collapsed() -> None:
    assert normalize("  UNION   SELECT  ") == "union select"


def test_mixed_case_sql_keyword() -> None:
    assert normalize("UnIoN SeLeCt") == "union select"
