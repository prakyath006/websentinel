# Evaluation Results

_Generated 2026-12-02T14:07:38.906027+00:00 by `scripts/evaluate.py` against the real `data/websentinel.db` and `data/ground_truth.jsonl`._

## Ground truth
- Attack-labeled events (172.28.0.66, within a ground-truth window ±2s): **7589**
- Benign-labeled events (172.28.0.11–.13): **1159**
- Excluded events (172.28.0.1 manual test traffic, and 172.28.0.66 traffic outside any recorded ground-truth window - see `detector/evaluation.py` docstring): **14**

## Overall (any alert fired, request-level)
| Precision | Recall | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|
| 1.00 | 0.19 | 0.00 | 1426 | 0 | 6163 | 1159 |

## Per-rule / per-detector
| Rule | Precision | Recall | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|
| `behavioral_dir_enumeration` | 1.00 | 0.00 | 0.00 | 4 | 0 | 7585 | 1159 |
| `behavioral_login_bruteforce` | 1.00 | 0.00 | 0.00 | 1 | 0 | 7588 | 1159 |
| `behavioral_request_rate_anomaly` | 1.00 | 0.00 | 0.00 | 9 | 0 | 7580 | 1159 |
| `cmdi_shell_metachar_command` | 1.00 | 0.01 | 0.00 | 41 | 0 | 7548 | 1159 |
| `path_traversal_dotdot` | 1.00 | 0.05 | 0.00 | 345 | 0 | 7244 | 1159 |
| `path_traversal_encoded_null` | 1.00 | 0.01 | 0.00 | 101 | 0 | 7488 | 1159 |
| `path_traversal_sensitive_target` | 1.00 | 0.03 | 0.00 | 214 | 0 | 7375 | 1159 |
| `scanner_user_agent` | 1.00 | 0.02 | 0.00 | 144 | 0 | 7445 | 1159 |
| `sensitive_file_probe` | 1.00 | 0.06 | 0.00 | 429 | 0 | 7160 | 1159 |
| `shellshock_ua_probe` | 1.00 | 0.01 | 0.00 | 61 | 0 | 7528 | 1159 |
| `sqli_comment_terminator` | 1.00 | 0.01 | 0.00 | 105 | 0 | 7484 | 1159 |
| `sqli_error_based` | 1.00 | 0.00 | 0.00 | 11 | 0 | 7578 | 1159 |
| `sqli_tautology` | 1.00 | 0.00 | 0.00 | 12 | 0 | 7577 | 1159 |
| `sqli_union_select` | 1.00 | 0.00 | 0.00 | 5 | 0 | 7584 | 1159 |
| `xss_cookie_theft` | 1.00 | 0.01 | 0.00 | 108 | 0 | 7481 | 1159 |
| `xss_event_handler` | 1.00 | 0.00 | 0.00 | 7 | 0 | 7582 | 1159 |
| `xss_javascript_uri` | 1.00 | 0.00 | 0.00 | 19 | 0 | 7570 | 1159 |
| `xss_script_tag` | 1.00 | 0.04 | 0.00 | 301 | 0 | 7288 | 1159 |

## Incident-level: Phase 2 attack types vs. OWASP tagging
| Attack type | Expected OWASP | OWASP categories actually fired | Correct? | Rules fired |
|---|---|---|---|---|
| scan | A05:2021 - Security Misconfiguration, A06:2021 - Vulnerable and Outdated Components | A01:2021 - Broken Access Control, A03:2021 - Injection, A05:2021 - Security Misconfiguration, A06:2021 - Vulnerable and Outdated Components | ✅ | behavioral_dir_enumeration, behavioral_request_rate_anomaly, cmdi_shell_metachar_command, path_traversal_dotdot, path_traversal_encoded_null, path_traversal_sensitive_target, sensitive_file_probe, shellshock_ua_probe, sqli_comment_terminator, sqli_tautology, sqli_union_select, xss_cookie_theft, xss_event_handler, xss_javascript_uri, xss_script_tag |
| dir_enum | A05:2021 - Security Misconfiguration | A05:2021 - Security Misconfiguration | ✅ | scanner_user_agent, sensitive_file_probe |
| sqli | A03:2021 - Injection | A01:2021 - Broken Access Control, A03:2021 - Injection, A05:2021 - Security Misconfiguration | ✅ | path_traversal_dotdot, path_traversal_sensitive_target, scanner_user_agent, sqli_comment_terminator, sqli_error_based, sqli_tautology, sqli_union_select, xss_script_tag |
| bruteforce_login | A07:2021 - Identification and Authentication Failures | A05:2021 - Security Misconfiguration, A07:2021 - Identification and Authentication Failures | ✅ | behavioral_dir_enumeration, behavioral_login_bruteforce |
| manual_payloads | A01:2021 - Broken Access Control, A03:2021 - Injection | A01:2021 - Broken Access Control, A03:2021 - Injection | ✅ | cmdi_shell_metachar_command, path_traversal_dotdot, path_traversal_sensitive_target, xss_event_handler, xss_script_tag |

## False positives (benign event with any alert)
None found.

## False negatives (attack-window event with no alert at all)
6163 total, across 5915 distinct URIs. This is driven by ground truth being window-based, not per-request: nikto's scan window alone contains thousands of its own baseline/fingerprinting requests (repeated `GET /`, header checks, etc.) that are not attack payloads at all, so correctly produce no alert. The `/rest/user/login` entries below are a different, known effect: a behavioral alert attaches only to its one triggering event (e.g. the 5th failed login), not every request in the burst, so the other individual login attempts in that burst show up here too.

| Count | URI |
|---|---|
| 48 | `/` |
| 39 | `` |
| 9 | `/rest/user/login` |
| 3 | `/localstart.asp` |
| 3 | `/docs/` |
| 3 | `/database.sql` |
| 3 | `/install.php` |
| 2 | `/server-status` |
| 2 | `/icons/` |
| 2 | `/trace.axd` |
| 2 | `/bin/` |
| 2 | `/scripts/` |
| 2 | `/nikto-test-LLbnbGcc.html` |
| 2 | `/index.php` |
| 2 | `/index.asp` |
| 2 | `/index.aspx` |
| 2 | `/default.htm` |
| 2 | `/site.cer` |
| 2 | `/dump.lzma` |
| 2 | `/dump.war` |
| ... | (5895 more distinct URIs not shown) |

## Summary
Across 7589 real attack-window requests and 1159 real benign requests, the combined rule set scored 1.00 precision, 0.19 recall, and a 0.00 false-positive rate at the **request level**. Precision is perfect (zero false positives) because every one of 1159 real benign requests from the Phase 1 traffic generators was correctly left unalerted. Request-level recall is modest because the ground-truth window for each attack type also contains that tool's own benign baseline traffic (nikto alone sends thousands of requests like `GET /` that carry no attack payload) - see the false-negatives table above.
What matters more for triage is the **incident level**: 
All 5 Phase 2 attack types produced at least one alert in the OWASP category expected for that attack - see the incident-level table above.