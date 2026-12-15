import io
import re

import pytest

from modules import report


def full_data():
    return {
        "result": {
            "url": "https://secure-login.example.xyz/verify?a=1&b=2",
            "hostname": "secure-login.example.xyz",
            "scheme": "https",
            "port": None,
            "path": "/verify",
            "ip_type": "Domain Name",
            "score": 40,
            "risk_level": "Medium",
            "indicators": ["Suspicious keywords found: login, secure, verify.", "Hostname contains a hyphen."],
            "notes": ["Certificate age is a weak signal on its own."],
            "brand_match": "paypal",
        },
        "dns": {"domain": "secure-login.example.xyz",
                "records": {"A": ["203.0.113.9"], "MX": ["0 ."], "NS": ["ns1.example.net."], "TXT": ["v=spf1 -all"]},
                "errors": []},
        "ssl": {"domain": "secure-login.example.xyz", "valid": True, "issuer": "Test CA",
                "subject": "secure-login.example.xyz", "valid_from": "x", "valid_until": "y",
                "days_remaining": 80, "certificate_age_days": 2, "hostname_match": True,
                "expiry_status": "Valid", "tls_version": "TLSv1.3", "san_domains": ["a.example.xyz"],
                "chain_length": 3, "chain_available": True, "resolved_ip": "203.0.113.9",
                "blocked": False, "errors": []},
        "vt": {"enabled": True, "found": True, "malicious": 3, "suspicious": 1, "harmless": 50,
               "undetected": 20, "last_analysis_date": "2026-12-10 03:41 UTC",
               "permalink": "https://www.virustotal.com/gui/url/" + "a" * 64, "error": None},
    }


def pdf_text(pdf):
    pypdf = pytest.importorskip("pypdf")
    reader = pypdf.PdfReader(io.BytesIO(pdf))
    return "\n".join(page.extract_text() for page in reader.pages), len(reader.pages)


# ---------- PDF generation ----------

def test_build_pdf_returns_a_pdf():
    pdf = report.build_pdf(full_data())

    assert pdf.startswith(b"%PDF") and b"%%EOF" in pdf[-1024:]


def test_pdf_contains_the_scan_details():
    text, _ = pdf_text(report.build_pdf(full_data()))

    assert "MEDIUM RISK" in text
    assert "40/100" in text
    assert "secure-login.example.xyz" in text
    assert "a=1&b=2" in text                      # '&' survived escaping
    assert "paypal" in text
    assert "VirusTotal Reputation" in text
    assert "SSL Certificate Analysis" in text


def test_special_and_unicode_characters_do_not_break_the_pdf():
    data = full_data()
    data["result"]["url"] = "https://example.com/p?x=<script>alert(1)</script>&y=\u041f\u0440\u0438\u0432\u0435\u0442"

    text, _ = pdf_text(report.build_pdf(data))

    assert "<script>alert(1)</script>" in text    # shown as text, not interpreted
    assert "\u041f\u0440\u0438\u0432\u0435\u0442" not in text  # not drawable -> '?'


def test_very_long_unbroken_url_does_not_crash():
    data = full_data()
    data["result"]["url"] = "https://example.com/" + "a" * 3000

    assert report.build_pdf(data).startswith(b"%PDF")


def test_many_items_flow_onto_extra_pages():
    data = full_data()
    data["result"]["indicators"] = [f"Indicator number {i}" for i in range(200)]

    _, pages = pdf_text(report.build_pdf(data))

    assert pages > 1


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(dns=None, ssl=None, vt=None),
        lambda d: d.update(ssl={"domain": "8.8.8.8", "skipped": True, "errors": []}),
        lambda d: d.update(ssl={"domain": "x.com", "valid": False, "blocked": True, "errors": ["blocked"]}),
        lambda d: d.update(vt={"enabled": True, "found": False, "error": None}),
        lambda d: d.update(vt={"enabled": True, "found": False, "error": "rate limit"}),
        lambda d: d.update(vt={"enabled": False}),
        lambda d: d.update(dns={"domain": "8.8.8.8", "records": {}, "errors": [], "message": "n/a"}),
        lambda d: d["result"].update(score=0, risk_level="Low", indicators=[], notes=[], brand_match=None),
        lambda d: d["result"].update(score=100, risk_level="High Risk"),
        lambda d: d["result"].update(score="not-a-number", risk_level=None, port=8080),
    ],
)
def test_incomplete_or_odd_data_still_builds(mutate):
    data = full_data()
    mutate(data)

    assert report.build_pdf(data).startswith(b"%PDF")


@pytest.mark.parametrize("data", [None, {}, {"result": {}}])
def test_empty_data_builds(data):
    assert report.build_pdf(data).startswith(b"%PDF")


# ---------- text helper ----------

@pytest.mark.parametrize(
    "value, expected",
    [
        ("<a>&", "&lt;a&gt;&amp;"),
        (None, "-"),
        ("", "-"),
        ("\u041f\u0440\u0438\u0432\u0435\u0442", "??????"),
        ("a\x00b", "ab"),
        ("ok \u2014 fine", "ok \u2014 fine"),
        (5, "5"),
    ],
)
def test_text_helper(value, expected):
    assert report._t(value) == expected


# ---------- in-memory store ----------

def test_store_roundtrip_returns_a_copy():
    token = report.save_report({"result": {"hostname": "a.com"}})

    first = report.get_report(token)
    first["result"]["hostname"] = "changed"

    assert report.get_report(token)["result"]["hostname"] == "a.com"


@pytest.mark.parametrize("token", ["", None, 123, "short", "../../etc/passwd", "a" * 100, "x y" * 8])
def test_invalid_tokens_are_rejected(token):
    assert report.get_report(token) is None


def test_unknown_valid_looking_token_is_none():
    assert report.get_report("A" * 22) is None


def test_reports_expire(monkeypatch):
    monkeypatch.setattr(report, "REPORT_TTL", -1)
    token = report.save_report({"result": {}})

    assert report.get_report(token) is None


def test_store_is_capped(monkeypatch):
    monkeypatch.setattr(report, "MAX_REPORTS", 3)
    tokens = [report.save_report({"n": i}) for i in range(5)]

    assert [report.get_report(t) is not None for t in tokens] == [False, False, True, True, True]


def test_tokens_are_unpredictable_and_unique():
    tokens = {report.save_report({}) for _ in range(20)}

    assert len(tokens) == 20 and all(len(t) >= 16 for t in tokens)


# ---------- download filename ----------

def test_filename_is_safe():
    assert report.report_filename("Example.COM").startswith("phishguard-report-example.com-")
    assert re.fullmatch(
        r"phishguard-report-[a-z0-9._-]+-\d{8}\.pdf",
        report.report_filename('evil"\r\nSet-Cookie: x=1'),
    )
    assert re.fullmatch(r"phishguard-report-report-\d{8}\.pdf", report.report_filename(None))


# ---------- Domain age in the PDF ----------

def test_pdf_shows_domain_registration_and_registrar():
    data = full_data()
    data["rdap"] = {"found": True, "created": "2026-12-09", "age_label": "3 days ago", "registrar": "Example Registrar Inc."}

    text, _ = pdf_text(report.build_pdf(data))

    assert "Domain registered" in text and "2026-12-09" in text and "3 days ago" in text
    assert "Example Registrar Inc." in text


@pytest.mark.parametrize("rdap", [None, {}, {"found": False}, {"found": True, "created": "2020-01-01", "age_label": "6 years ago"}])
def test_pdf_builds_with_or_without_domain_age(rdap):
    data = full_data()
    data["rdap"] = rdap

    pdf = report.build_pdf(data)

    assert pdf.startswith(b"%PDF")
    if not (rdap or {}).get("found"):
        assert "Domain registered" not in pdf_text(pdf)[0]
