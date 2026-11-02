"""Tests for the VirusTotal and AbuseIPDB lookups. Every call is mocked."""

import pytest
import requests

from conftest import FakeResponse, abuse_answer, vt_answer

import lookups

HASH = "a" * 64


def budget():
    """Return a fresh lookup budget for one email."""
    return {"left": lookups.VT_MAX_PER_EMAIL}


def test_no_key_means_no_request(monkeypatch):
    calls = []
    monkeypatch.setattr(lookups.requests, "get", lambda *a, **k: calls.append(a))
    assert lookups.virustotal("domain", "example.com", budget())["status"] == "not checked"
    assert lookups.abuseipdb("8.8.8.8")["status"] == "not checked"
    assert calls == []


def test_malicious_count_is_read(fake_get):
    fake_get.answer = lambda url, params: vt_answer(5)
    result = lookups.virustotal("domain", "example.com", budget())
    assert result["status"] == "checked" and result["malicious"] == 5
    assert fake_get.calls[0]["url"] == "https://www.virustotal.com/api/v3/domains/example.com"


def test_key_is_only_sent_in_header_and_redirects_are_off(fake_get):
    fake_get.answer = lambda url, params: vt_answer(0)
    lookups.virustotal("file", HASH, budget())
    call = fake_get.calls[0]
    assert call["headers"] == {"x-apikey": "fake-test-key-vt"}
    assert "fake-test-key" not in call["url"]
    assert call["allow_redirects"] is False


def test_url_is_looked_up_by_id_not_submitted(fake_get):
    fake_get.answer = lambda url, params: vt_answer(0)
    lookups.virustotal("url", "http://login.example.net/a", budget())
    assert fake_get.calls[0]["url"].startswith("https://www.virustotal.com/api/v3/urls/")
    assert "/analyse" not in fake_get.calls[0]["url"]


def test_not_found_is_no_data(fake_get):
    result = lookups.virustotal("domain", "example.com", budget())
    assert result["status"] == "no data"


def test_empty_answer_is_not_treated_as_clean(fake_get):
    fake_get.answer = lambda url, params: FakeResponse(200, {"data": {"attributes": {}}})
    assert lookups.virustotal("domain", "example.com", budget())["status"] == "no data"


@pytest.mark.parametrize("status", [301, 401, 429, 500])
def test_errors_are_not_checked_and_hide_the_key(fake_get, status):
    fake_get.answer = lambda url, params: FakeResponse(status)
    result = lookups.virustotal("domain", "example.com", budget())
    assert result["status"] == "not checked"
    assert str(status) in result["detail"]
    assert "fake-test-key" not in result["detail"]


def test_network_error_is_not_checked(fake_get):
    def fail(url, params):
        raise requests.ConnectionError("fake-test-key-vt should never appear")
    fake_get.answer = fail
    result = lookups.virustotal("domain", "example.com", budget())
    assert result == lookups.not_checked("network error (ConnectionError)")


@pytest.mark.parametrize("kind, value", [("domain", "x.example.com/../../users/me"),
                                         ("domain", "example.com?x=1"),
                                         ("file", "not-a-hash"),
                                         ("ip", "1.2.3.4/../x")])
def test_odd_values_never_reach_the_api(fake_get, kind, value):
    assert lookups.virustotal(kind, value, budget())["status"] == "not checked"
    assert fake_get.calls == []


def test_cap_stops_lookups(fake_get):
    fake_get.answer = lambda url, params: vt_answer(0)
    shared = {"left": 2}
    results = [lookups.virustotal("domain", f"site{n}.example.com", shared) for n in range(3)]
    assert [r["status"] for r in results] == ["checked", "checked", "not checked"]
    assert "cap" in results[2]["detail"]
    assert len(fake_get.calls) == 2


def test_same_indicator_is_only_looked_up_once(fake_get):
    fake_get.answer = lambda url, params: vt_answer(0)
    lookups.virustotal("domain", "example.com", budget())
    lookups.virustotal("domain", "example.com", budget())
    assert len(fake_get.calls) == 1


def test_virustotal_waits_15_seconds_between_calls(fake_get, monkeypatch):
    waits = []
    monkeypatch.setattr(lookups.time, "sleep", waits.append)
    monkeypatch.setattr(lookups.time, "monotonic", lambda: 1000.0)  # no time passes
    fake_get.answer = lambda url, params: vt_answer(0)
    lookups.virustotal("domain", "a.example.com", budget())
    lookups.virustotal("domain", "b.example.com", budget())
    assert waits == [lookups.VT_WAIT]


def test_abuseipdb_score_is_read(fake_get):
    fake_get.answer = lambda url, params: abuse_answer(90)
    result = lookups.abuseipdb("8.8.8.8")
    assert result["status"] == "checked" and result["score"] == 90
    call = fake_get.calls[0]
    assert call["params"] == {"ipAddress": "8.8.8.8", "maxAgeInDays": 90}
    assert call["headers"]["Key"] == "fake-test-key-abuse"
    assert call["allow_redirects"] is False


def test_abuseipdb_skips_private_ips(fake_get):
    assert lookups.abuseipdb("10.0.0.1")["status"] == "not checked"
    assert fake_get.calls == []


def test_abuseipdb_answer_without_score_is_not_checked(fake_get):
    fake_get.answer = lambda url, params: FakeResponse(200, {"data": {}})
    assert lookups.abuseipdb("8.8.8.8")["status"] == "not checked"
