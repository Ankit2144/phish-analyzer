"""End-to-end tests: analyze whole demo emails with mocked lookups."""

import analyze
import lookups

from conftest import DEMO_EMAILS, TEST_EMAILS, FakeResponse, abuse_answer, vt_answer


def test_phishing_demo_is_malicious_when_virustotal_flags_the_link(fake_get, tmp_path):
    bad_url_path = lookups.vt_path("url", "http://login.example.net/verify?id=12345")

    def answer(url, params):
        return vt_answer(7) if url.endswith(bad_url_path) else vt_answer(0)
    fake_get.answer = answer

    verdict, path, findings = analyze.analyze_email(DEMO_EMAILS / "phishing.eml", False, str(tmp_path))
    assert verdict == "Malicious"
    assert any(level == "malicious" and "7 engines" in text for level, text in findings)
    assert path.startswith(str(tmp_path))


def test_clean_demo_is_clean_when_every_lookup_is_clean(fake_get, tmp_path):
    fake_get.answer = lambda url, params: abuse_answer(0) if "abuseipdb" in url else vt_answer(0)
    verdict, _path, _findings = analyze.analyze_email(DEMO_EMAILS / "clean.eml", False, str(tmp_path))
    assert verdict == "Clean"


def test_clean_demo_is_incomplete_when_the_cap_is_hit(fake_get, monkeypatch, tmp_path):
    fake_get.answer = lambda url, params: vt_answer(0)
    monkeypatch.setattr(lookups, "VT_MAX_PER_EMAIL", 1)
    verdict, path, _findings = analyze.analyze_email(DEMO_EMAILS / "clean.eml", False, str(tmp_path))
    assert verdict == "Clean (incomplete)"
    assert "1-lookup cap reached" in open(path, encoding="utf-8").read()


def test_clean_demo_is_incomplete_when_a_lookup_fails(fake_get, tmp_path):
    fake_get.answer = lambda url, params: FakeResponse(429) if "/urls/" in url else vt_answer(0)
    verdict, _path, _findings = analyze.analyze_email(DEMO_EMAILS / "clean.eml", False, str(tmp_path))
    assert verdict == "Clean (incomplete)"


def test_offline_makes_no_lookups(monkeypatch, tmp_path):
    def must_not_run(*args, **kwargs):
        raise AssertionError("lookup called in offline mode")
    monkeypatch.setattr(lookups, "virustotal", must_not_run)
    monkeypatch.setattr(lookups, "abuseipdb", must_not_run)
    verdict, _path, _findings = analyze.analyze_email(DEMO_EMAILS / "clean.eml", True, str(tmp_path))
    assert verdict == "Clean (incomplete)"


def test_offline_command_line_does_not_read_env(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(analyze, "load_dotenv", lambda: (_ for _ in ()).throw(AssertionError(".env read")))
    assert analyze.main([str(DEMO_EMAILS), "--offline", "--report-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "Verdict: Suspicious" in output and "Verdict: Clean (incomplete)" in output
    assert len(list(tmp_path.glob("*.html"))) == 2


def test_terminal_escape_codes_are_not_printed(tmp_path, capsys):
    eml = tmp_path / "escape.eml"
    eml.write_bytes(b"From: a@example.com\r\nContent-Type: text/plain\r\n\r\n"
                    b"http://login.example.net/\x1b[2Jclear\r\n")
    analyze.main([str(eml), "--offline", "--report-dir", str(tmp_path)])
    assert "\x1b" not in capsys.readouterr().out


def test_one_broken_email_does_not_stop_the_rest(monkeypatch, tmp_path, capsys):
    real = analyze.analyze_email

    def sometimes_broken(path, offline, reports_dir):
        if "auth_injection" in str(path):
            raise KeyError("boom")
        return real(path, offline, reports_dir)
    monkeypatch.setattr(analyze, "analyze_email", sometimes_broken)
    analyze.main([str(TEST_EMAILS), "--offline", "--report-dir", str(tmp_path)])
    output = capsys.readouterr().out
    assert "could not analyze: KeyError" in output
    assert "Verdict:" in output  # forged_hops.eml was still analyzed


def test_huge_file_is_refused(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(analyze, "MAX_EML_BYTES", 10)
    analyze.main([str(DEMO_EMAILS / "clean.eml"), "--offline", "--report-dir", str(tmp_path)])
    assert "larger than 25 MB" in capsys.readouterr().out
