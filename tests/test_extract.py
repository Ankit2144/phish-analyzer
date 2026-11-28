"""Tests for pulling URLs, domains, IPs and attachment hashes out of an email."""

import base64
import hashlib

from conftest import DEMO_EMAILS, email_from_text, load_email

import extract


def test_finds_urls_and_domains_in_phishing_demo():
    findings = []
    found = extract.extract_indicators(load_email(DEMO_EMAILS / "phishing.eml"), findings)
    assert "http://login.example.net/verify?id=12345" in found["urls"]
    assert "http://track.example.net/open.gif" in found["urls"]
    assert set(found["domains"]) == {"login.example.net", "track.example.net", "www.example.com"}


def test_attachment_is_hashed_not_saved(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # anything written would land here
    found = extract.extract_indicators(load_email(DEMO_EMAILS / "phishing.eml"), [])
    data = base64.b64decode("JVBERi0xLjQKRmFrZSBkZW1vIGZpbGUgLSBub3QgYSByZWFsIFBERi4K")
    assert found["attachments"] == [{"name": "invoice.pdf", "type": "application/pdf",
                                     "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}]
    assert list(tmp_path.iterdir()) == []


def test_link_text_with_other_domain_is_flagged():
    findings = []
    extract.extract_indicators(load_email(DEMO_EMAILS / "phishing.eml"), findings)
    assert ("suspicious", "Link text shows www[.]example[.]com but the link really goes to "
                          "login[.]example[.]net.") in findings


def test_matching_link_text_is_not_flagged():
    findings = []
    extract.extract_indicators(load_email(DEMO_EMAILS / "clean.eml"), findings)
    assert findings == []


def test_only_public_ips_are_kept():
    msg = email_from_text("From: a@example.com\nContent-Type: text/plain\n\n"
                          "see 8.8.8.8 and 10.0.0.1 and 192.0.2.5 and 999.1.1.1\n")
    found = extract.extract_indicators(msg, [])
    assert found["ips"] == ["8.8.8.8"]


def test_ip_in_url_goes_to_ips_not_domains():
    msg = email_from_text("From: a@example.com\nContent-Type: text/plain\n\nhttp://1.1.1.1/login\n")
    found = extract.extract_indicators(msg, [])
    assert found["ips"] == ["1.1.1.1"] and found["domains"] == []


def test_non_english_domain_is_shown_in_xn_form():
    assert extract.url_host("http://exämple.com/") == "xn--exmple-cua.com"
