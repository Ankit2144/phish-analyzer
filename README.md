# Phishing Email Analyzer

A Python command-line tool that checks `.eml` files for signs of phishing and writes a safe, offline HTML report for each one.

It reads each email as text. It never opens a link, never runs an attachment and never writes an attachment to disk.

![HTML report for the fake demo phishing email](docs/sample-report.png)

*Report for the fake demo email `demo/phishing.eml`, run with `--offline` ([full report](docs/sample-report.html)).*

## What it checks

| Area | What the tool does |
|---|---|
| **SPF / DKIM / DMARC** | Reads the results from the topmost `Authentication-Results` header, and only trusts it if your provider (`mx.google.com`) added it. `fail`, `softfail` and `permerror` are marked suspicious. Lower `Authentication-Results` headers are only compared with the trusted one. If they disagree, that is flagged, because the sender can fake lower headers. |
| **Sender mismatches** | Compares the base domains of `From`, `Reply-To` and `Return-Path`. A different `Reply-To` domain is suspicious. A different `Return-Path` domain is only a note if DMARC passed (mailing services do this normally). If DMARC did not pass, it is suspicious. |
| **Sender IP** | Takes the sender IP from the `Received` header where `mx.google.com` accepted the email. Every hop below it is listed as **unverified**, because the sender could have written those hops. |
| **Links whose text hides a different site** | Flags HTML links whose visible text shows one domain (for example `https://www.example.com/account`) while the real `href` goes to another (`login.example.net`). |
| **Domains and URLs** | Collects `http(s)` URLs from plain text, from visible HTML text and from `href`, `src` and `action` attributes. Non-English domain names are shown in their `xn--` form, which makes look-alike letters easy to spot. |
| **IPs** | Collects public IPv4 addresses from the body and IPs used as URL hosts. Private and reserved addresses are dropped. |
| **Attachment hashes** | Hashes each attachment with SHA-256 in memory, and records its name, type and size. |
| **VirusTotal lookups** | Looks up hashes, domains, IPs and URLs. Lookups only read existing results: nothing is uploaded, and URLs are looked up by ID, never submitted for scanning. 3 or more engines flagging an item makes it malicious. 1–2 engines make it suspicious. |
| **AbuseIPDB lookups** | Checks public IPs (reports from the last 90 days). An abuse score of 75 or higher is malicious. 25 or higher is suspicious. |
| **MITRE ATT&CK** | Maps every email to T1566 (Phishing). It adds T1566.001 (Spearphishing Attachment) if the email has attachments, and T1566.002 (Spearphishing Link) if it has URLs. |
| **HTML report** | One report per email, with the verdict, the reasons, what was not checked, the ATT&CK mapping, the auth results, the sender domains, the Received hops, the indicator lookups and the attachment hashes. See [`docs/sample-report.html`](docs/sample-report.html). |

**Verdicts:** `Malicious`, `Suspicious` or `Clean`. If anything could not be checked (offline mode, no API key, the lookup cap, an API error), a clean email is shown as `Clean (incomplete)`, never just `Clean`.

## Security hardening

The email is written by the attacker, so the tool treats every part of it as hostile. Each point below is covered by a test in `tests/`:

- **Fake auth results are ignored.** Quoted text and `(comments)` are removed before parsing, so a fake `dmarc=pass` hidden in a sender address like `dmarc=pass@...` is not believed. A header from a look-alike host such as `mx.google.com.example.net` is not trusted.
- **Forged Received hops are not trusted.** The provider name must match exactly, and hops below the provider's hop are marked unverified.
- **API keys stay private.** Keys are sent only in request headers, never in the URL. Redirects are not followed, so a key is never sent to another server. Error messages show only the HTTP code or error type, never the key.
- **Input is checked before any lookup.** A value that is not a real hash, domain, IP or URL (for example `x.example.com/../../users/me`) never reaches the API.
- **An empty answer is not "clean".** A VirusTotal reply with no scan results counts as "no data", not "0 engines".
- **The report is safe to open.** A Content-Security-Policy of `default-src 'none'` blocks scripts and all network loads. All email text is HTML-escaped. There are no `href` or `src` attributes. Every URL, domain and IP is defanged (`hxxp://login[.]example[.]net`).
- **Safe report file names.** A name like `..\..\evil name.eml` cannot write outside the report folder.
- **Attachments are never saved.** They are hashed in memory only.
- **Terminal escape codes in the email are not printed** to the console.
- **Limits:** files over 25 MB are refused. One broken email does not stop the rest of a folder. VirusTotal lookups are capped at 20 per email and spaced 15 seconds apart (free-tier rate limit).
- **`--offline` does not even read `.env`.**

## Testing

- **55 pytest tests**, which use only fake emails (`demo/` and `tests/emails/`) that use reserved example domains and IPs.
- **No network.** A shared fixture blocks all real network calls and removes any API keys. Lookup tests use a fake API with fake keys.
- **GitHub Actions** runs three jobs on every push, with read-only repository permissions:
  - `pytest` (Python 3.12)
  - `pip-audit`, which checks the pinned dependencies for known vulnerabilities
  - `gitleaks`, which scans the full git history for secrets

Run the tests locally:

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest -v
```

## Setup (Windows)

```powershell
git clone https://github.com/Ankit2144/phish-analyzer.git
cd phish-analyzer
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

For live lookups, create a file named `.env` in the project folder:

```
VIRUSTOTAL_API_KEY=your-virustotal-key
ABUSEIPDB_API_KEY=your-abuseipdb-key
```

`.env` is in `.gitignore`. If a key is missing, those lookups are skipped and listed under "Not checked" in the report. Free API keys work; the tool waits between calls to stay inside the free rate limits.

## How to run

```powershell
# One file
.venv\Scripts\python analyze.py samples\email.eml

# Every .eml file in a folder
.venv\Scripts\python analyze.py samples

# No VirusTotal / AbuseIPDB lookups (no network, .env not read)
.venv\Scripts\python analyze.py samples --offline

# Choose where the HTML reports go (default: reports\)
.venv\Scripts\python analyze.py demo --offline --report-dir docs
```

`samples\` and `reports\` are both in `.gitignore`, because real emails and their reports can contain sensitive data.

## Example

Real output from the fake demo phishing email:

```
> .venv\Scripts\python analyze.py demo/phishing.eml --offline

Analyzing demo/phishing.eml
  checking file 3bee516e97199c6134ae557a6307d76e60443e52b6d6cdd9d6848f434a4a9099
  checking domain example[.]com
  checking domain mailer[.]example[.]net
  checking domain example[.]org
  checking domain login[.]example[.]net
  checking domain track[.]example[.]net
  checking domain www[.]example[.]com
  checking url hxxp://login[.]example[.]net/verify?id=12345
  checking url hxxp://track[.]example[.]net/open[.]gif
  checking url hxxps://www[.]example[.]com/account
  Verdict: Suspicious
   - [suspicious] SPF result is 'softfail'.
   - [suspicious] DKIM result is 'fail'.
   - [suspicious] DMARC result is 'fail'.
   - [suspicious] A lower Authentication-Results header (from relay[.]example[.]net) says spf=pass, but mx.google.com says spf=softfail. Lower headers can be faked.
   - [suspicious] A lower Authentication-Results header (from relay[.]example[.]net) says dkim=pass, but mx.google.com says dkim=fail. Lower headers can be faked.
   - [suspicious] A lower Authentication-Results header (from relay[.]example[.]net) says dmarc=pass, but mx.google.com says dmarc=fail. Lower headers can be faked.
   - [suspicious] Reply-To domain example[.]org differs from From domain example[.]com. Replies would go somewhere else.
   - [suspicious] Return-Path domain mailer[.]example[.]net differs from From domain example[.]com and DMARC did not pass.
   - [suspicious] Link text shows www[.]example[.]com but the link really goes to login[.]example[.]net.
  Report:  reports\phishing_20261128-155110.html
```

In offline mode, the "checking" lines only list the indicators. Nothing is looked up. The verdict is `Suspicious`, not `Malicious`, because a `Malicious` verdict needs a VirusTotal or AbuseIPDB result. In the tests, the same email becomes `Malicious` when a mocked VirusTotal answer flags its link. The HTML report for this email is in [`docs/sample-report.html`](docs/sample-report.html).

## Limitations

- **Gmail only, for now.** The trusted provider is set to `mx.google.com` (`PROVIDER_HOST` in `headers.py`). For emails received by another provider, the tool trusts no auth results and finds no sender IP until you change that value.
- **Simplified base domains.** "Same domain" uses a short built-in list of two-part suffixes (like `co.uk`), not the full Public Suffix List.
- **The verdict is rule-based.** The tool does not read the wording of the message (urgency, requests for payment), does not detect look-alike domains (it only shows them in `xn--` form) and does not read QR codes or images.
- **Attachments are hashed, not analyzed.** A new or changed file will have no VirusTotal history.
- **New phishing links are often unknown.** URLs are never submitted for scanning, so a new link usually shows "no data". The report counts these but does not treat them as malicious.
- **Link-text check is narrow.** It only flags `<a>` tags whose visible text looks like a domain or URL.
- **IPs:** only IPv4 addresses are collected from the body text.
- **Slow with free API keys.** VirusTotal lookups wait 15 seconds apart and stop after 20 per email. Results are cached only for the current run.
- **Input:** `.eml` files only, up to 25 MB.

## Safety

**Never open links or attachments in real phishing emails**, not even to "check" them. Use this tool, which only reads them as text, or an isolated sandbox. Keep real samples in `samples\` (git-ignored), and treat the reports as sensitive: they contain the sender's details and the indicators.
