import pytest

from modules.analyzer import (
    analyze_url,
    apply_certificate_signals,
    apply_virustotal_signals,
)


# (url, expected_score, expected_risk_level)
SCORE_CASES = [
    ("https://example.com", 0, "Low"),
    ("example.com", 0, "Low"),                                   # scheme added
    ("http://example.com", 10, "Low"),                           # non-HTTPS
    ("https://bit.ly/abc123", 20, "Low"),                        # shortener
    ("https://notbit.ly", 0, "Low"),                             # not an exact shortener
    ("https://accountants.com", 0, "Low"),                       # no substring keyword match
    ("https://a.b.c.example.com", 10, "Low"),                    # excessive subdomains
    ("https://xn--pple-43d.com", 15, "Low"),                     # punycode only (no hyphen rule)
    ("http://127.0.0.1:5000/", 15, "Low"),                       # loopback: http + port only
    ("https://paypal.com@evil.com/login", 20, "Low"),            # '@' + 'login'
    # 4 keywords (20) + hyphen (5) + .xyz (5) = 30 -> boundary is Medium
    ("https://secure-login.example.xyz/verify/account", 30, "Medium"),
    # http (10) + public IP (25) + 'login' (5)
    ("http://8.8.8.8/login", 40, "Medium"),
    # long (10) + http (10) + '@' (15) + public IP (25) + port (5) + keywords capped (20)
    (
        "http://user@8.8.8.8:8080/login/verify/account/update/secure/" + "a" * 80,
        85,
        "High",
    ),
]


@pytest.mark.parametrize("url, score, level", SCORE_CASES)
def test_scores(url, score, level):
    result = analyze_url(url)

    assert "error" not in result
    assert result["score"] == score
    assert result["risk_level"] == level


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "ftp://example.com",
        "javascript:alert(1)",
        "https://exa mple.com",
        "https://" + "a" * 3000,
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "http://127.1/",
        "http://999.1.1.1/",
    ],
)
def test_invalid_input_returns_error(bad_url):
    assert "error" in analyze_url(bad_url)


def test_score_is_capped_at_100():
    result = analyze_url("http://user@8.8.8.8:8080/login/verify/account/" + "a" * 200)
    assert result["score"] <= 100


def test_private_ip_is_informational_only():
    result = analyze_url("https://192.168.1.10")

    assert result["ip_type"] == "Private IP"
    assert result["score"] == 0
    assert any("informational" in note for note in result["notes"])


def test_result_has_template_keys():
    result = analyze_url("https://example.com")

    for key in (
        "url", "hostname", "scheme", "port", "path",
        "ip_type", "score", "risk_level", "indicators", "notes",
    ):
        assert key in result


# ---------- Certificate age signal ----------

def _ssl(age, valid=True):
    return {"valid": valid, "certificate_age_days": age}


def test_new_cert_with_keywords_adds_15_and_changes_level():
    result = analyze_url("https://secure-login.example.xyz/verify")
    assert result["score"] == 25 and result["risk_level"] == "Low"

    result = apply_certificate_signals(result, _ssl(2))

    assert result["score"] == 40
    assert result["risk_level"] == "Medium"
    assert any("issued very recently" in i for i in result["indicators"])
    assert any("common phishing pattern" in i for i in result["indicators"])


def test_new_cert_without_keywords_adds_only_5():
    result = apply_certificate_signals(analyze_url("https://example.com"), _ssl(3))

    assert result["score"] == 5
    assert result["risk_level"] == "Low"
    assert not any("common phishing pattern" in i for i in result["indicators"])


@pytest.mark.parametrize("ssl_result", [_ssl(60), _ssl(8), _ssl(2, valid=False), _ssl(None), None, {}])
def test_cert_signal_does_not_apply(ssl_result):
    result = apply_certificate_signals(analyze_url("https://secure-login.example.xyz/verify"), ssl_result)
    assert result["score"] == 25


def test_cert_signal_boundary_is_7_days():
    assert apply_certificate_signals(analyze_url("https://example.com"), _ssl(7))["score"] == 5
    assert apply_certificate_signals(analyze_url("https://example.com"), _ssl(8))["score"] == 0


def test_cert_signal_score_capped_at_100():
    result = {"score": 95, "risk_level": "High", "indicators": [], "notes": [], "keywords": ["login"]}
    assert apply_certificate_signals(result, _ssl(1))["score"] == 100


def test_cert_signal_ignores_error_results():
    assert apply_certificate_signals({"error": "x"}, _ssl(1)) == {"error": "x"}


# ---------- Brand impersonation ----------
# (url, expected_score, expected_brand)
BRAND_CASES = [
    ("https://paypa1.com", 30, "paypal"),                    # look-alike character
    ("https://g00gle.com", 30, "google"),
    ("https://arnazon.com", 30, "amazon"),                   # rn -> m
    ("https://googel.com", 25, "google"),                    # transposition
    ("https://paypall.com", 25, "paypal"),                   # extra letter
    ("https://pay-pal.com", 30, "paypal"),                   # hyphen split 25 + hyphen 5
    ("https://paypal-login.com", 30, "paypal"),              # 20 + hyphen 5 + 'login' 5
    ("https://paypal.com.evil.xyz", 25, "paypal"),           # brand in subdomain 20 + .xyz 5
    ("https://paypalsecure.com", 20, "paypal"),              # brand + deceptive word
    ("https://securepaypal.com", 20, "paypal"),
]


@pytest.mark.parametrize("url, score, brand", BRAND_CASES)
def test_brand_impersonation_detected(url, score, brand):
    result = analyze_url(url)

    assert result["brand_match"] == brand
    assert result["score"] == score


@pytest.mark.parametrize(
    "url, score",
    [
        ("https://paypal.com", 0),
        ("https://www.paypal.com/signin", 5),     # only the 'signin' keyword
        ("https://mail.google.com", 0),
        ("https://google.com.bd", 0),             # brand label, country domain
        ("https://github.io", 0),
        ("https://google-analytics.com", 5),      # official domain: hyphen only
        ("https://googlesyndication.com", 0),
        ("https://snapple.com", 0),               # brand is only a substring
        ("https://appleton.com", 0),
        ("https://finance.com", 0),               # real word near 'binance'
        ("https://example.com", 0),
    ],
)
def test_legitimate_domains_not_flagged(url, score):
    result = analyze_url(url)

    assert result["brand_match"] is None
    assert result["score"] == score


def test_brand_match_is_none_for_ip_hosts():
    assert analyze_url("http://8.8.8.8/")["brand_match"] is None


# ---------- VirusTotal signal ----------

def _vt(malicious=0, suspicious=0, **extra):
    data = {"enabled": True, "found": True, "error": None,
            "malicious": malicious, "suspicious": suspicious}
    data.update(extra)
    return data


@pytest.mark.parametrize(
    "malicious, suspicious, points",
    [(7, 0, 60), (5, 0, 60), (4, 0, 30), (1, 3, 30), (0, 2, 10), (0, 0, 0)],
)
def test_virustotal_scoring(malicious, suspicious, points):
    result = apply_virustotal_signals(
        analyze_url("https://example.com"), _vt(malicious, suspicious)
    )

    assert result["score"] == points


def test_virustotal_high_detections_make_url_high_risk():
    result = apply_virustotal_signals(analyze_url("https://example.com"), _vt(9))

    assert result["risk_level"] == "High"
    assert any("VirusTotal" in i for i in result["indicators"])


@pytest.mark.parametrize(
    "vt_result",
    [
        None,
        {},
        {"enabled": False, "found": True, "malicious": 9},
        {"enabled": True, "found": False, "malicious": 9},
        {"enabled": True, "found": True, "error": "boom", "malicious": 9},
    ],
)
def test_virustotal_signal_does_not_apply(vt_result):
    result = apply_virustotal_signals(analyze_url("https://example.com"), vt_result)

    assert result["score"] == 0


def test_virustotal_score_capped_at_100():
    result = {"score": 80, "risk_level": "High", "indicators": [], "notes": []}

    assert apply_virustotal_signals(result, _vt(10))["score"] == 100


def test_virustotal_ignores_error_results():
    assert apply_virustotal_signals({"error": "x"}, _vt(9)) == {"error": "x"}


# ---------- Domain age signal ----------

from modules.analyzer import apply_domain_age_signals


def _rdap(age, **extra):
    data = {"found": True, "error": None, "age_days": age}
    data.update(extra)
    return data


@pytest.mark.parametrize(
    "age, points",
    [(0, 25), (3, 25), (7, 25), (8, 15), (30, 15), (31, 5), (90, 5), (91, 0), (400, 0), (5000, 0)],
)
def test_domain_age_scoring_boundaries(age, points):
    result = apply_domain_age_signals(analyze_url("https://example.com"), _rdap(age))

    assert result["score"] == points


def test_new_domain_adds_a_readable_warning_and_can_change_the_level():
    result = analyze_url("https://secure-login.example.xyz/verify")        # 25 points, Low
    result = apply_domain_age_signals(result, _rdap(2))

    assert result["score"] == 50 and result["risk_level"] == "Medium"
    assert any("registered only 2 day(s) ago" in i for i in result["indicators"])


@pytest.mark.parametrize(
    "rdap",
    [None, {}, {"found": False, "age_days": 1}, {"found": True, "age_days": None},
     {"found": True, "age_days": 1, "error": "boom"}],
)
def test_domain_age_signal_does_not_apply(rdap):
    assert apply_domain_age_signals(analyze_url("https://example.com"), rdap)["score"] == 0


def test_domain_age_score_is_capped_and_errors_are_ignored():
    result = {"score": 90, "risk_level": "High", "indicators": [], "notes": []}

    assert apply_domain_age_signals(result, _rdap(1))["score"] == 100
    assert apply_domain_age_signals({"error": "x"}, _rdap(1)) == {"error": "x"}


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://example.com", "example.com"),
        ("https://a.b.example.com/x", "example.com"),
        ("https://example.co.uk", "example.co.uk"),
        ("https://sub.example.xyz", "example.xyz"),
        ("http://8.8.8.8/", None),
        ("http://localhost/", None),
    ],
)
def test_registered_domain_is_extracted(url, expected):
    assert analyze_url(url)["registered_domain"] == expected
