"""Decide the verdict and write the HTML report.

The report is safe to open: inline CSS only, nothing loaded from the
internet, a CSP that blocks scripts, all email text escaped, and every
URL/domain/IP defanged so nothing is clickable.
"""

import os
import re
from datetime import datetime
from html import escape

from common import defang

CSS = """
body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1f2328; background: #ffffff; }
h1 { margin-bottom: 4px; } h2 { margin-top: 28px; border-bottom: 1px solid #d0d7de; padding-bottom: 4px; }
.verdict { display: inline-block; padding: 8px 16px; border-radius: 6px; font-size: 22px; font-weight: bold; color: #fff; }
.malicious { background: #cf222e; } .suspicious { background: #bf8700; } .clean { background: #1a7f37; }
.tag { display: inline-block; min-width: 80px; padding: 1px 6px; border-radius: 4px; font-size: 12px; color: #fff; text-align: center; }
.tag.note { background: #57606a; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; word-break: break-all; }
th { background: #f6f8fa; }
ul { padding-left: 20px; } li { margin: 4px 0; }
.muted { color: #57606a; font-size: 13px; }
"""

# Blocks scripts, images, fonts, frames and network requests. Only inline CSS may run.
CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

LEVEL_ORDER = {"malicious": 0, "suspicious": 1, "note": 2}


def decide_verdict(findings, unchecked):
    """Return Malicious, Suspicious or Clean. Clean is marked incomplete if anything wasn't checked."""
    levels = {level for level, _text in findings}
    if "malicious" in levels:
        return "Malicious"
    if "suspicious" in levels:
        return "Suspicious"
    return "Clean (incomplete)" if unchecked else "Clean"


def mitre_techniques(found):
    """Return the MITRE ATT&CK T1566 phishing techniques that match this email."""
    techniques = [("T1566", "Phishing")]
    if found["attachments"]:
        techniques.append(("T1566.001", "Spearphishing Attachment"))
    if found["urls"]:
        techniques.append(("T1566.002", "Spearphishing Link"))
    return techniques


def table(headings, rows):
    """Build an HTML table. Every cell is escaped."""
    head = "".join(f"<th>{escape(h)}</th>" for h in headings)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(cell))}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def bullet_list(items, empty_text):
    """Build an HTML bullet list of escaped text, or a 'nothing here' line."""
    if not items:
        return f"<p class='muted'>{escape(empty_text)}</p>"
    return "<ul>" + "".join(f"<li>{escape(item)}</li>" for item in items) + "</ul>"


def build_html(result):
    """Build the full HTML report from the analysis result."""
    verdict = result["verdict"]
    verdict_class = verdict.split()[0].lower()

    findings = sorted(result["findings"], key=lambda f: LEVEL_ORDER[f[0]])
    reasons = "".join(f"<li><span class='tag {level}'>{level.upper()}</span> {escape(text)}</li>"
                      for level, text in findings)
    reasons = f"<ul>{reasons}</ul>" if reasons else "<p class='muted'>No problems found.</p>"

    auth = result["auth"]
    auth_rows = [(m.upper(), auth[m]) for m in ("spf", "dkim", "dmarc")]
    auth_note = "" if auth["trusted"] else "<p class='muted'>Not trusted: no valid provider header.</p>"

    senders = result["senders"]
    sender_rows = [
        ("From", defang(senders["from"]) or "(none)"),
        ("Reply-To", ", ".join(defang(d) for d in senders["reply_to"]) or "(none)"),
        ("Return-Path", defang(senders["return_path"]) or "(none)"),
    ]

    sender = result["sender"]
    hop_rows = [("Verified (accepted by provider)", defang(sender["ip"] or "unknown"),
                 defang(sender["hop"] or "(not found)"))]
    hop_rows += [("Unverified", defang(h["ip"] or "-"), defang(h["header"])) for h in sender["unverified"]]

    indicator_rows = [(row["type"], defang(row["value"]), row["vt"]["detail"],
                       row["abuse"]["detail"] if row["abuse"] else "-") for row in result["indicators"]]
    attachment_rows = [(a["name"], a["type"], a["size"], a["sha256"]) for a in result["attachments"]]
    mitre_rows = [(tid, name) for tid, name in result["mitre"]]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<title>Phishing report - {escape(result['name'])}</title>
<style>{CSS}</style>
</head>
<body>
<h1>Phishing analysis report</h1>
<p class="muted">File: {escape(result['name'])} &middot; Analyzed: {escape(result['analyzed'])}</p>
<p class="muted">Subject: {escape(result['subject'])}</p>
<div class="verdict {verdict_class}">{escape(verdict)}</div>

<h2>Reasons</h2>
{reasons}

<h2>Not checked</h2>
{bullet_list(result['unchecked'], 'Everything was checked.')}

<h2>MITRE ATT&amp;CK</h2>
{table(['Technique', 'Name'], mitre_rows)}

<h2>SPF / DKIM / DMARC</h2>
{auth_note}
{table(['Check', 'Result'], auth_rows)}

<h2>Sender domains</h2>
{table(['Header', 'Domain'], sender_rows)}

<h2>Received hops</h2>
<p class="muted">Only the hop where your provider accepted the email is trusted. Lower hops can be faked by the sender.</p>
{table(['Trust', 'IP', 'Received header'], hop_rows)}

<h2>Indicators and lookups</h2>
{table(['Type', 'Value (defanged)', 'VirusTotal', 'AbuseIPDB'], indicator_rows) if indicator_rows else "<p class='muted'>None found.</p>"}

<h2>Attachments (hashed only, never opened)</h2>
{table(['Name', 'Type', 'Size (bytes)', 'SHA-256'], attachment_rows) if attachment_rows else "<p class='muted'>None.</p>"}
</body>
</html>
"""


def write_report(result, reports_dir="reports"):
    """Save the HTML report in the reports folder and return its path."""
    os.makedirs(reports_dir, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", os.path.splitext(result["name"])[0])[:60]
    path = os.path.join(reports_dir, f"{safe_name}_{datetime.now():%Y%m%d-%H%M%S}.html")
    with open(path, "w", encoding="utf-8") as file:
        file.write(build_html(result))
    return path
