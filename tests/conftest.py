"""Shared test setup.

Every test runs with the network blocked and with no API keys, so a test
can never reach VirusTotal or AbuseIPDB. Tests that need a lookup use the
`fake_get` fixture, which pretends to be the API.
"""

import socket
from email import policy
from email.parser import BytesParser
from pathlib import Path

import pytest
import requests

import lookups

ROOT = Path(__file__).resolve().parent.parent
TEST_EMAILS = ROOT / "tests" / "emails"
DEMO_EMAILS = ROOT / "demo"


class FakeResponse:
    """A pretend HTTP response with a status code and a JSON body."""

    def __init__(self, status_code=200, data=None):
        """Save the status code and the JSON body to return."""
        self.status_code = status_code
        self._data = data

    def json(self):
        """Return the JSON body, or fail like requests does when there is none."""
        if self._data is None:
            raise ValueError("no JSON")
        return self._data


class FakeGet:
    """Stands in for requests.get: records every call and returns a prepared answer."""

    def __init__(self):
        """Start with no calls and a default "not found" answer."""
        self.calls = []
        self.answer = lambda url, params: FakeResponse(404)

    def __call__(self, url, params=None, headers=None, timeout=None, allow_redirects=True):
        """Record the call and return whatever `answer` gives for this URL."""
        self.calls.append({"url": url, "params": params, "headers": headers,
                           "timeout": timeout, "allow_redirects": allow_redirects})
        return self.answer(url, params)


def vt_answer(malicious, harmless=60):
    """Return a pretend VirusTotal answer where `malicious` engines flag the item."""
    stats = {"malicious": malicious, "suspicious": 0, "harmless": harmless, "undetected": 10}
    return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": stats}}})


def abuse_answer(score):
    """Return a pretend AbuseIPDB answer with this abuse score."""
    return FakeResponse(200, {"data": {"abuseConfidenceScore": score, "totalReports": 3}})


@pytest.fixture(autouse=True)
def safe_test_environment(monkeypatch):
    """Block real network calls, remove any real API keys and reset lookup state."""
    def blocked(*args, **kwargs):
        raise RuntimeError("Real network calls are not allowed in tests")

    monkeypatch.setattr(requests.sessions.Session, "request", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.setattr(lookups.time, "sleep", lambda seconds: None)
    lookups.CACHE.clear()
    lookups.LAST_CALL.clear()


@pytest.fixture
def fake_get(monkeypatch):
    """Replace requests.get with a fake API and give it fake (not real) keys."""
    fake = FakeGet()
    monkeypatch.setattr(lookups.requests, "get", fake)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fake-test-key-vt")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "fake-test-key-abuse")
    return fake


def load_email(path):
    """Parse an .eml file the same way the analyzer does."""
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def email_from_text(text):
    """Parse an email written as a string inside a test."""
    return BytesParser(policy=policy.default).parsebytes(text.encode("utf-8"))
