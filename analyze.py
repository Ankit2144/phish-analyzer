"""Phishing email analyzer.

Usage (from the project folder, with the virtual environment):
    .venv\\Scripts\\python analyze.py samples\\email.eml
    .venv\\Scripts\\python analyze.py samples              (every .eml in the folder)
    .venv\\Scripts\\python analyze.py samples --offline    (skip VirusTotal/AbuseIPDB)
"""

import argparse
import os
import sys
from datetime import datetime
from email import policy
from email.parser import BytesParser

from dotenv import load_dotenv

import extract
import headers
import lookups
import report
from common import defang, is_public_ip

OFFLINE = {"status": "not checked", "malicious": 0, "score": 0, "detail": "offline mode"}


def find_eml_files(paths):
    """Turn the command-line paths (files or folders) into a list of .eml files."""
    files = []
    for path in paths:
        if os.path.isdir(path):
            files += sorted(os.path.join(path, name) for name in os.listdir(path) if name.lower().endswith(".eml"))
        else:
            files.append(path)
    return files


def run_lookups(found, offline):
    """Look up every indicator. Order: attachments, domains, IPs, then URLs (there are usually many)."""
    budget = {"left": lookups.VT_MAX_PER_EMAIL}
    rows = []
    groups = [("file", [a["sha256"] for a in found["attachments"]]),
              ("domain", found["domains"]), ("ip", found["ips"]), ("url", found["urls"])]
    for kind, values in groups:
        for value in values:
            print(f"  checking {kind} {defang(value)}")
            vt = OFFLINE if offline else lookups.virustotal(kind, value, budget)
            abuse = None
            if kind == "ip":
                abuse = OFFLINE if offline else lookups.abuseipdb(value)
            rows.append({"type": kind, "value": value, "vt": vt, "abuse": abuse})
    return rows


def judge_lookups(rows, findings, unchecked):
    """Turn lookup results into findings, and list anything that couldn't be checked."""
    no_data = 0
    for row in rows:
        label = f"{row['type']} {defang(row['value'])}"
        vt = row["vt"]
        if vt["status"] == "not checked":
            unchecked.append(f"{label} - VirusTotal: {vt['detail']}")
        elif vt["status"] == "no data":
            no_data += 1
        elif vt["malicious"] >= 3:
            findings.append(("malicious", f"VirusTotal: {vt['malicious']} engines flag {label}."))
        elif vt["malicious"] >= 1:
            findings.append(("suspicious", f"VirusTotal: {vt['malicious']} engine(s) flag {label}."))

        abuse = row["abuse"]
        if abuse is None:
            continue
        if abuse["status"] == "not checked":
            unchecked.append(f"{label} - AbuseIPDB: {abuse['detail']}")
        elif abuse["score"] >= 75:
            findings.append(("malicious", f"AbuseIPDB: {label} has abuse score {abuse['score']}/100."))
        elif abuse["score"] >= 25:
            findings.append(("suspicious", f"AbuseIPDB: {label} has abuse score {abuse['score']}/100."))
    if no_data:
        findings.append(("note", f"{no_data} indicator(s) were unknown to VirusTotal (new phishing links often are)."))


def analyze_email(path, offline):
    """Analyze one .eml file, write its HTML report and return (verdict, report path, findings)."""
    with open(path, "rb") as file:
        msg = BytesParser(policy=policy.default).parse(file)

    findings = []
    auth = headers.check_authentication(msg, findings)
    senders = headers.compare_senders(msg, auth, findings)
    sender = headers.find_sender_ip(msg, findings)
    found = extract.extract_indicators(msg, findings)

    # Also look up the sender domains and the verified sender IP.
    sender_domains = [senders["from"], senders["return_path"]] + senders["reply_to"]
    found["domains"] = extract.unique(d for d in sender_domains + found["domains"] if d)
    if sender["ip"] and is_public_ip(sender["ip"]):
        found["ips"] = extract.unique([sender["ip"]] + found["ips"])

    rows = run_lookups(found, offline)
    unchecked = []
    judge_lookups(rows, findings, unchecked)

    findings = extract.unique(findings)
    verdict = report.decide_verdict(findings, unchecked)
    result = {
        "name": os.path.basename(path),
        "analyzed": f"{datetime.now():%Y-%m-%d %H:%M:%S}",
        "subject": str(msg.get("Subject", "")),
        "verdict": verdict,
        "findings": findings,
        "unchecked": unchecked,
        "auth": auth,
        "senders": senders,
        "sender": sender,
        "indicators": rows,
        "attachments": found["attachments"],
        "mitre": report.mitre_techniques(found),
    }
    return verdict, report.write_report(result), findings


def main():
    """Read the command line and analyze each email."""
    sys.stdout.reconfigure(errors="replace")  # don't crash on odd characters in the console
    parser = argparse.ArgumentParser(description="Analyze .eml files for phishing.")
    parser.add_argument("paths", nargs="+", help=".eml files or folders containing them")
    parser.add_argument("--offline", action="store_true", help="skip VirusTotal and AbuseIPDB lookups")
    args = parser.parse_args()

    load_dotenv()  # loads the API keys from .env (they are never printed)
    files = find_eml_files(args.paths)
    if not files:
        print("No .eml files found.")
        return 1

    for path in files:
        print(f"\nAnalyzing {path}")
        try:
            verdict, report_path, findings = analyze_email(path, args.offline)
        except OSError as error:
            print(f"  could not read file: {error.strerror}")
            continue
        print(f"  Verdict: {verdict}")
        for level, text in findings:
            if level != "note":
                print(f"   - [{level}] {text}")
        print(f"  Report:  {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
