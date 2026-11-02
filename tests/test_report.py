"""Tests for the verdict and the HTML report."""

import re

import report


def sample_result(**changes):
    """Return a small, made-up analysis result for building a report."""
    result = {
        "name": "test.eml",
        "analyzed": "2026-11-02 10:00:00",
        "subject": '<script>alert("x")</script>',
        "verdict": "Suspicious",
        "findings": [("suspicious", "Reply-To differs <b>bold</b>")],
        "unchecked": [],
        "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "trusted": True},
        "senders": {"from": "example.com", "reply_to": ["example.org"], "return_path": ""},
        "sender": {"ip": "198.51.100.23", "hop": "from a.example.net ([198.51.100.23]) by mx.google.com",
                   "unverified": [{"ip": "192.0.2.1", "header": "from b.example.com ([192.0.2.1])"}]},
        "indicators": [{"type": "url", "value": "http://login.example.net/a",
                        "vt": {"detail": "1 of 70 engines"}, "abuse": None}],
        "attachments": [],
        "mitre": [("T1566", "Phishing"), ("T1566.002", "Spearphishing Link")],
    }
    result.update(changes)
    return result


def test_verdict_levels():
    assert report.decide_verdict([("malicious", "x"), ("suspicious", "y")], []) == "Malicious"
    assert report.decide_verdict([("suspicious", "y"), ("note", "z")], []) == "Suspicious"
    assert report.decide_verdict([("note", "z")], []) == "Clean"


def test_clean_is_never_shown_without_incomplete_when_something_was_skipped():
    assert report.decide_verdict([], ["url x - offline mode"]) == "Clean (incomplete)"


def test_mitre_techniques():
    found = {"attachments": [{"name": "a"}], "urls": ["http://x.example.com"]}
    ids = [tid for tid, _name in report.mitre_techniques(found)]
    assert ids == ["T1566", "T1566.001", "T1566.002"]
    assert [t for t, _n in report.mitre_techniques({"attachments": [], "urls": []})] == ["T1566"]


def test_report_blocks_scripts_and_loads_nothing():
    html = report.build_html(sample_result())
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert "<script" not in html
    assert "&lt;script&gt;" in html
    assert "<b>bold</b>" not in html
    assert not re.search(r"\b(href|src)\s*=", html)
    assert "<link" not in html


def test_report_defangs_urls_and_hops():
    html = report.build_html(sample_result())
    assert "http://" not in html
    assert "hxxp://login[.]example[.]net/a" in html
    assert "from a[.]example[.]net" in html


def test_report_file_name_is_safe(tmp_path):
    path = report.write_report(sample_result(name="..\\..\\evil name.eml"), str(tmp_path))
    assert path.startswith(str(tmp_path))
    assert re.fullmatch(r"[A-Za-z0-9_-]+_\d{8}-\d{6}\.html", path[len(str(tmp_path)) + 1:])
