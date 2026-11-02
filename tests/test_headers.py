"""Tests for SPF/DKIM/DMARC, sender domain comparison and sender IP."""

from conftest import TEST_EMAILS, DEMO_EMAILS, email_from_text, load_email

import headers


def levels(findings):
    """Return just the levels of a list of findings."""
    return [level for level, _text in findings]


def test_reads_results_from_provider_header():
    findings = []
    auth = headers.check_authentication(load_email(DEMO_EMAILS / "clean.eml"), findings)
    assert auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass", "trusted": True}
    assert findings == []


def test_fake_dmarc_pass_in_sender_address_is_ignored():
    findings = []
    auth = headers.check_authentication(load_email(TEST_EMAILS / "auth_injection.eml"), findings)
    assert auth["dmarc"] == "fail"
    assert auth["spf"] == "softfail"
    assert ("suspicious", "DMARC result is 'fail'.") in findings


def test_parse_ignores_comments_and_quoted_text():
    header = ('mx.google.com; spf=fail (dkim=pass dmarc=pass) smtp.mailfrom="dmarc=pass;x"@example.net; '
              "dmarc=fail header.from=example.com")
    assert headers.parse_auth_results(header) == {"spf": "fail", "dmarc": "fail"}


def test_lower_header_that_disagrees_is_flagged():
    findings = []
    auth = headers.check_authentication(load_email(DEMO_EMAILS / "phishing.eml"), findings)
    assert auth["trusted"] and auth["dmarc"] == "fail"
    disagree = [text for level, text in findings if "lower Authentication-Results" in text]
    assert len(disagree) == 3  # spf, dkim and dmarc all disagree
    assert all(level == "suspicious" for level, text in findings if text in disagree)


def test_header_not_from_provider_is_not_trusted():
    findings = []
    auth = headers.check_authentication(load_email(TEST_EMAILS / "forged_hops.eml"), findings)
    assert auth["trusted"] is False
    assert auth["dmarc"] == "none"
    assert "suspicious" in levels(findings)


def test_missing_auth_header_is_suspicious():
    findings = []
    headers.check_authentication(email_from_text("From: a@example.com\n\nhi\n"), findings)
    assert levels(findings) == ["suspicious"]


def test_subdomain_counts_as_same_domain():
    msg = email_from_text("From: a@example.com\nReply-To: b@help.example.com\n"
                          "Return-Path: <c@mail.example.com>\n\nhi\n")
    findings = []
    headers.compare_senders(msg, {"dmarc": "fail"}, findings)
    assert findings == []


def test_reply_to_mismatch_is_suspicious():
    msg = email_from_text("From: a@example.com\nReply-To: b@example.org\n\nhi\n")
    findings = []
    headers.compare_senders(msg, {"dmarc": "pass"}, findings)
    assert levels(findings) == ["suspicious"]


def test_return_path_mismatch_is_note_when_dmarc_passes():
    msg = email_from_text("From: a@example.com\nReturn-Path: <b@example.net>\n\nhi\n")
    findings = []
    headers.compare_senders(msg, {"dmarc": "pass"}, findings)
    assert levels(findings) == ["note"]


def test_return_path_mismatch_is_suspicious_when_dmarc_fails():
    msg = email_from_text("From: a@example.com\nReturn-Path: <b@example.net>\n\nhi\n")
    findings = []
    headers.compare_senders(msg, {"dmarc": "fail"}, findings)
    assert levels(findings) == ["suspicious"]


def test_sender_ip_comes_from_provider_hop():
    findings = []
    sender = headers.find_sender_ip(load_email(DEMO_EMAILS / "phishing.eml"), findings)
    assert sender["ip"] == "198.51.100.23"
    assert [hop["ip"] for hop in sender["unverified"]] == ["192.0.2.55"]


def test_fake_provider_name_is_not_trusted():
    findings = []
    sender = headers.find_sender_ip(load_email(TEST_EMAILS / "forged_hops.eml"), findings)
    assert sender["ip"] is None
    assert [hop["ip"] for hop in sender["unverified"]] == ["198.51.100.77", "192.0.2.88"]
    assert "suspicious" in levels(findings)
