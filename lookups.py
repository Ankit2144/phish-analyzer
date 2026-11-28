"""Look up indicators on VirusTotal and AbuseIPDB.

Safety: only GET lookups of hashes, URLs, domains and IPs. Nothing is ever
uploaded or submitted for scanning. API keys come from .env and are never
printed or logged (error messages only show the error type or HTTP code).
Redirects are not followed, so a key can never be sent to another server.
"""

import base64
import os
import re
import time
from urllib.parse import quote

import requests

from common import is_domain, is_ip, is_public_ip

VT_URL = "https://www.virustotal.com/api/v3"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"

VT_WAIT = 15            # free VirusTotal: 4 lookups per minute
ABUSE_WAIT = 1          # free AbuseIPDB: 1,000 lookups per day, be gentle
VT_MAX_PER_EMAIL = 20   # keeps us well inside VirusTotal's 500 per day
TIMEOUT = 20            # seconds to wait for an answer

CACHE = {}        # results already looked up during this run
LAST_CALL = {}    # time of the last call to each service


def not_checked(detail):
    """Return the result used when a lookup couldn't be done."""
    return {"status": "not checked", "malicious": 0, "score": 0, "detail": detail}


def wait_for_rate_limit(service, seconds):
    """Sleep until at least `seconds` have passed since the last call to this service."""
    last = LAST_CALL.get(service)
    if last is not None:
        pause = seconds - (time.monotonic() - last)
        if pause > 0:
            if pause > 2:
                print(f"    waiting {pause:.0f}s for the {service} free rate limit...")
            time.sleep(pause)
    LAST_CALL[service] = time.monotonic()


def http_error(response):
    """Turn a failed HTTP response into a short message (no headers, no key)."""
    reasons = {401: "API key rejected", 403: "access denied", 429: "rate limit or daily quota reached"}
    if 300 <= response.status_code < 400:
        return f"unexpected redirect, not followed (HTTP {response.status_code})"
    return f"{reasons.get(response.status_code, 'request failed')} (HTTP {response.status_code})"


def read_json(response):
    """Return the JSON body of a response, or {} if it isn't valid JSON."""
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def is_valid_indicator(kind, value):
    """Return True if the value really is a hash, URL, domain or IP.

    Values come from the email, which the attacker wrote, so odd text
    (like "x.com/../../users/me") must never reach the API address.
    """
    if kind == "file":
        return re.fullmatch(r"[0-9a-f]{64}", value) is not None
    if kind == "domain":
        return is_domain(value)
    if kind == "ip":
        return is_ip(value)
    return value.lower().startswith(("http://", "https://")) and len(value) <= 2048


def vt_path(kind, value):
    """Return the VirusTotal API path for a file hash, URL, domain or IP."""
    if kind == "url":
        url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
        return f"urls/{url_id}"
    folder = {"file": "files", "domain": "domains", "ip": "ip_addresses"}[kind]
    return f"{folder}/{quote(value, safe='')}"  # quote() turns any "/" into %2F


def virustotal(kind, value, budget):
    """Look up one indicator on VirusTotal.

    `budget` is a dict like {"left": 20} shared by all lookups for one email.
    Returns a dict with "status" ("checked", "no data" or "not checked"),
    "malicious" (number of engines) and "detail" (text for the report).
    """
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        return not_checked("no VirusTotal key in .env")
    if not is_valid_indicator(kind, value):
        return not_checked(f"not a valid {kind}, skipped")
    if (kind, value) in CACHE:
        return CACHE[(kind, value)]
    if budget["left"] <= 0:
        return not_checked(f"{VT_MAX_PER_EMAIL}-lookup cap reached")
    budget["left"] -= 1

    wait_for_rate_limit("VirusTotal", VT_WAIT)
    try:
        response = requests.get(f"{VT_URL}/{vt_path(kind, value)}", headers={"x-apikey": key},
                                timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as error:
        return not_checked(f"network error ({type(error).__name__})")

    if response.status_code == 404:
        result = {"status": "no data", "malicious": 0, "detail": "not known to VirusTotal"}
    elif response.status_code != 200:
        return not_checked(http_error(response))
    else:
        data = read_json(response).get("data") or {}
        stats = (data.get("attributes") or {}).get("last_analysis_stats") or {}
        total = sum(v for v in stats.values() if isinstance(v, int))
        if total == 0:  # an empty answer must not look like "0 engines, so it's clean"
            result = {"status": "no data", "malicious": 0, "detail": "VirusTotal has no scan results"}
        else:
            malicious = stats.get("malicious", 0)
            result = {"status": "checked", "malicious": malicious,
                      "detail": f"{malicious} of {total} engines say malicious, {stats.get('suspicious', 0)} suspicious"}
    CACHE[(kind, value)] = result
    return result


def abuseipdb(ip):
    """Look up one public IP on AbuseIPDB.

    Returns a dict with "status" ("checked" or "not checked"),
    "score" (abuse confidence 0-100) and "detail" (text for the report).
    """
    key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        return not_checked("no AbuseIPDB key in .env")
    if not is_public_ip(ip):
        return not_checked("not a public IP, skipped")
    if ("abuse", ip) in CACHE:
        return CACHE[("abuse", ip)]

    wait_for_rate_limit("AbuseIPDB", ABUSE_WAIT)
    try:
        response = requests.get(ABUSE_URL, params={"ipAddress": ip, "maxAgeInDays": 90},
                                headers={"Key": key, "Accept": "application/json"},
                                timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as error:
        return not_checked(f"network error ({type(error).__name__})")

    if response.status_code != 200:
        return not_checked(http_error(response))

    data = read_json(response).get("data") or {}
    score = data.get("abuseConfidenceScore")
    if not isinstance(score, int):
        return not_checked("AbuseIPDB answer had no score")
    result = {"status": "checked", "score": score,
              "detail": f"abuse score {score}/100 from {data.get('totalReports', 0)} reports"}
    CACHE[("abuse", ip)] = result
    return result
