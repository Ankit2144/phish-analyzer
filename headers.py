"""Header checks: SPF/DKIM/DMARC, sender address comparison and sender IP.

Each check adds findings to a list as (level, text) pairs, where level is
"malicious", "suspicious" or "note".
"""

import re
from email.utils import getaddresses

from common import base_domain, clean, defang, is_ip, is_public_ip

# Your email provider's receiving server. Only headers it added are trusted.
# Everything below its Received header could have been written by the sender.
PROVIDER_HOST = "mx.google.com"

# Results that mean a check really failed (others like "none" are just notes).
FAIL_RESULTS = {"fail", "softfail", "permerror"}


def authserv_id(header):
    """Return the server name at the start of an Authentication-Results header."""
    return header.split(";")[0].strip().lower()


def parse_auth_results(header):
    """Read the spf=, dkim= and dmarc= results from one Authentication-Results header.

    The sender controls parts of this header (their address, comments), so
    "quoted text" and (comments) are removed first, and a result only counts
    at the start of a ;-separated part. This stops a fake "dmarc=pass" hidden
    in an address like dmarc=pass@example.com from being believed.
    """
    text = re.sub(r'"[^"]*"', "", header)
    while True:  # remove (comments), innermost first, until none are left
        without_comments = re.sub(r"\([^()]*\)", "", text)
        if without_comments == text:
            break
        text = without_comments

    results = {}
    for part in text.split(";")[1:]:  # part 0 is the server name
        match = re.match(r"\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", part, re.IGNORECASE)
        if match and match.group(1).lower() not in results:  # keep the first result for each method
            results[match.group(1).lower()] = match.group(2).lower()
    return results


def check_authentication(msg, findings):
    """Return SPF/DKIM/DMARC results from the topmost Authentication-Results header.

    Only the topmost header is trusted, because your provider adds it on top.
    Lower ones could be faked by the sender, so they are only compared with
    the trusted one and flagged if they disagree.
    """
    auth = {"spf": "none", "dkim": "none", "dmarc": "none", "trusted": False}
    all_headers = [clean(h) for h in msg.get_all("Authentication-Results", [])]

    if not all_headers:
        findings.append(("suspicious", "No Authentication-Results header, so SPF/DKIM/DMARC could not be checked."))
        return auth

    top = all_headers[0]
    if authserv_id(top) != PROVIDER_HOST:
        findings.append(("suspicious", f"The topmost Authentication-Results header was not added by {PROVIDER_HOST}, "
                                       "so its SPF/DKIM/DMARC results are not trusted."))
        return auth

    auth.update(parse_auth_results(top))
    auth["trusted"] = True

    for method in ("spf", "dkim", "dmarc"):
        result = auth[method]
        if result in FAIL_RESULTS:
            findings.append(("suspicious", f"{method.upper()} result is '{result}'."))
        elif result != "pass":
            findings.append(("note", f"{method.upper()} result is '{result}'."))

    for lower in all_headers[1:]:
        for method, result in parse_auth_results(lower).items():
            if result != auth[method]:
                added_by = defang(authserv_id(lower)) or "unknown"
                findings.append(("suspicious", f"A lower Authentication-Results header (from {added_by}) says "
                                               f"{method}={result}, but {PROVIDER_HOST} says {method}={auth[method]}. "
                                               "Lower headers can be faked."))
    return auth


def address_domains(values):
    """Return the domain of every email address in a list of header values."""
    domains = []
    for _name, address in getaddresses([str(v) for v in values]):
        if "@" in address:
            domains.append(address.rsplit("@", 1)[1].strip().lower().rstrip("."))
    return domains


def compare_senders(msg, auth, findings):
    """Compare the base domains of From, Reply-To and Return-Path."""
    from_domains = address_domains(msg.get_all("From", []))
    reply_domains = address_domains(msg.get_all("Reply-To", []))
    return_domains = address_domains(msg.get_all("Return-Path", [])[:1])  # topmost one only

    senders = {
        "from": from_domains[0] if from_domains else "",
        "reply_to": reply_domains,
        "return_path": return_domains[0] if return_domains else "",
    }
    from_domain = senders["from"]
    if not from_domain:
        findings.append(("suspicious", "The From header has no readable email address."))
        return senders

    for domain in reply_domains:
        if base_domain(domain) != base_domain(from_domain):
            findings.append(("suspicious", f"Reply-To domain {defang(domain)} differs from From domain "
                                           f"{defang(from_domain)}. Replies would go somewhere else."))

    return_domain = senders["return_path"]
    if return_domain and base_domain(return_domain) != base_domain(from_domain):
        text = f"Return-Path domain {defang(return_domain)} differs from From domain {defang(from_domain)}"
        if auth["dmarc"] == "pass":
            findings.append(("note", text + ", but DMARC passed (normal for mailing services)."))
        else:
            findings.append(("suspicious", text + " and DMARC did not pass."))
    return senders


def ip_from_received(header):
    """Return the IP in [brackets] from the 'from' part of a Received header, or None."""
    from_part = re.split(r"\bby\b", header, maxsplit=1)[0]
    for candidate in re.findall(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]", from_part):
        if is_ip(candidate):
            return candidate
    return None


def find_sender_ip(msg, findings):
    """Find the sender IP from the Received header where your provider accepted the email.

    Received headers are added on top, so the first one that says
    "by mx.google.com" (searching from the top) is the real handover.
    Headers below it were written before your provider got the email,
    so they are shown as "unverified".
    """
    received = [clean(h) for h in msg.get_all("Received", [])]
    sender = {"ip": None, "hop": None, "unverified": []}

    accept_index = None
    for index, header in enumerate(received):
        # "(?![\w.-])" makes sure a fake name like mx.google.com.example.net doesn't match
        if re.search(r"\bby\s+" + re.escape(PROVIDER_HOST) + r"(?![\w.-])", header, re.IGNORECASE):
            accept_index = index
            break

    if accept_index is None:
        findings.append(("suspicious", f"No Received header from {PROVIDER_HOST} was found, so the sender IP is unknown."))
        lower_hops = received
    else:
        sender["hop"] = received[accept_index]
        sender["ip"] = ip_from_received(sender["hop"])
        lower_hops = received[accept_index + 1:]
        if sender["ip"] is None:
            findings.append(("suspicious", f"Could not read the sender IP from the {PROVIDER_HOST} Received header."))
        elif not is_public_ip(sender["ip"]):
            findings.append(("note", f"Sender IP {sender['ip']} is not a public internet address."))

    for header in lower_hops:
        sender["unverified"].append({"ip": ip_from_received(header), "header": header})
    return sender
