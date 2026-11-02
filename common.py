"""Small helper functions shared by the other files."""

import ipaddress
import re

# Public suffixes made of two parts, like "co.uk". This is a short list,
# not the full Public Suffix List, to keep the code simple.
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "co.jp", "co.nz", "co.za", "com.br", "com.cn", "com.mx", "com.tr",
}


# A normal domain name: letters, digits and dashes separated by dots.
DOMAIN_PATTERN = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def clean(value):
    """Turn a header value into one line with single spaces."""
    return " ".join(str(value).split())


def base_domain(domain):
    """Return the base domain, e.g. 'mail.amazon.com' -> 'amazon.com'."""
    parts = domain.lower().strip().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_domain(text):
    """Return True if the text is a normal domain name like 'mail.example.com'."""
    return len(text) <= 253 and DOMAIN_PATTERN.fullmatch(text) is not None


def is_ip(text):
    """Return True if the text is an IP address (IPv4 or IPv6)."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def is_public_ip(text):
    """Return True if the text is a public internet IP (not private or local)."""
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def defang(text):
    """Make a URL, domain or IP safe to show: 'http' -> 'hxxp', '.' -> '[.]'."""
    text = re.sub(r"^http", "hxxp", text, flags=re.IGNORECASE)
    return text.replace(".", "[.]")


def printable(text):
    """Replace control characters (like terminal escape codes) with '?' so text is safe to print."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))
