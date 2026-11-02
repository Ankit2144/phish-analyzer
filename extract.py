"""Extract URLs, domains, IPs and attachment hashes from an email.

Nothing here opens a link or an attachment. Links are only read as text,
and attachments are only hashed in memory (never saved or run).
"""

import hashlib
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from common import base_domain, defang, is_ip, is_public_ip

URL_PATTERN = re.compile(r"https?://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Link text that looks like a domain or URL, e.g. "paypal.com" or "https://www.paypal.com/login"
SHOWN_DOMAIN = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?", re.IGNORECASE)


class HtmlScanner(HTMLParser):
    """Reads HTML as text and collects links. It never loads anything."""

    def __init__(self):
        """Set up empty lists for what we collect."""
        super().__init__(convert_charrefs=True)
        self.urls = []         # URLs from href/src/action attributes
        self.links = []        # (href, visible text) for each <a> tag
        self.text = []         # visible text pieces
        self.open_link = None  # [href, text pieces] while inside an <a> tag

    def handle_starttag(self, tag, attrs):
        """Called for each opening tag: save link targets."""
        for name, value in attrs:
            if name in ("href", "src", "action") and value and value.strip().lower().startswith(("http://", "https://")):
                self.urls.append(value.strip())
        if tag == "a":
            self.open_link = [(dict(attrs).get("href") or "").strip(), []]

    def handle_data(self, data):
        """Called for text between tags: save it."""
        self.text.append(data)
        if self.open_link is not None:
            self.open_link[1].append(data)

    def handle_endtag(self, tag):
        """Called for each closing tag: finish the current <a> link."""
        if tag == "a" and self.open_link is not None:
            href, pieces = self.open_link
            self.links.append((href, " ".join("".join(pieces).split())))
            self.open_link = None


def unique(items):
    """Remove duplicates but keep the original order."""
    return list(dict.fromkeys(items))


def url_host(url):
    """Return the host name of a URL in lowercase, or '' if it can't be read.

    Non-English domain names are turned into their "xn--" form, which is
    what lookup services use and which shows look-alike letters clearly.
    """
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def find_urls(text):
    """Find http(s) URLs in plain text."""
    return [url.rstrip(".,;:!?") for url in URL_PATTERN.findall(text)]


def find_ips(text):
    """Find valid IPv4 addresses in plain text."""
    return [ip for ip in IPV4_PATTERN.findall(text) if is_ip(ip)]


def read_text(part):
    """Return the text of an email part, even if its charset is broken."""
    try:
        return part.get_content()
    except (LookupError, ValueError):
        data = part.get_payload(decode=True) or b""
        return data.decode("utf-8", errors="replace")


def hash_attachment(part):
    """Return the name, type, size and SHA-256 hash of an attachment (in memory only)."""
    data = part.get_payload(decode=True) or b""
    return {
        "name": part.get_filename() or "(no name)",
        "type": part.get_content_type(),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def check_link_text(links, findings):
    """Flag links whose visible text shows a different domain than the real href."""
    for href, text in links:
        real_host = url_host(href) if href.lower().startswith(("http://", "https://")) else ""
        shown = SHOWN_DOMAIN.fullmatch(text.strip())
        if real_host and shown:
            shown_domain = shown.group(1).lower()
            if base_domain(shown_domain) != base_domain(real_host):
                findings.append(("suspicious", f"Link text shows {defang(shown_domain)} but the link "
                                               f"really goes to {defang(real_host)}."))


def extract_indicators(msg, findings):
    """Collect URLs, domains, public IPs and attachment hashes from the email body."""
    urls, ips, links, attachments = [], [], [], []

    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment" or part.get_filename():
            attachments.append(hash_attachment(part))
        elif part.get_content_type() == "text/plain":
            text = read_text(part)
            urls += find_urls(text)
            ips += find_ips(text)
        elif part.get_content_type() == "text/html":
            scanner = HtmlScanner()
            scanner.feed(read_text(part))
            scanner.close()
            visible_text = " ".join(scanner.text)
            urls += scanner.urls + find_urls(visible_text)
            ips += find_ips(visible_text)
            links += scanner.links

    check_link_text(links, findings)

    urls = unique(urls)
    hosts = unique(url_host(url) for url in urls if url_host(url))
    domains = [host for host in hosts if not is_ip(host)]
    ips = unique(ip for ip in ips + [h for h in hosts if is_ip(h)] if is_public_ip(ip))
    return {"urls": urls, "domains": domains, "ips": ips, "attachments": attachments}
