import time

import pytest

import app as appmod

SSL_OK = {
    "domain": "example.com", "valid": True, "issuer": "Test CA", "subject": "example.com",
    "valid_from": "x", "valid_until": "y", "days_remaining": 80, "certificate_age_days": 30,
    "hostname_match": True, "expiry_status": "Valid", "tls_version": "TLSv1.3",
    "san_domains": [], "chain_length": 3, "chain_available": True,
    "resolved_ip": "203.0.113.9", "blocked": False, "errors": [],
}
DNS_OK = {"domain": "example.com", "records": {"A": ["203.0.113.9"]}, "errors": []}
VT_OK = {"enabled": True, "found": False, "error": None}


def slow(value, delay):
    def function(*args, **kwargs):
        time.sleep(delay)
        return value
    return function


def boom(*args, **kwargs):
    raise RuntimeError("secret internal detail")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    return appmod.app.test_client()


def scan(client, url="https://example.com"):
    return client.post("/", data={"url": url})


def test_slow_lookups_run_at_the_same_time(client, monkeypatch):
    monkeypatch.setattr(appmod, "lookup_dns", slow(DNS_OK, 0.3))
    monkeypatch.setattr(appmod, "check_ssl_certificate", slow(SSL_OK, 0.3))
    monkeypatch.setattr(appmod, "lookup_url", slow(VT_OK, 0.3))

    started = time.perf_counter()
    response = scan(client)
    elapsed = time.perf_counter() - started

    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert elapsed < 0.7                      # sequential would take about 0.9 s
    assert "203.0.113.9" in page              # DNS result arrived
    assert "TLSv1.3" in page                  # SSL result arrived
    assert "VirusTotal reputation" in page    # VirusTotal result arrived


def test_results_are_still_combined_correctly(client, monkeypatch):
    young = dict(SSL_OK, certificate_age_days=2)
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: DNS_OK)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: young)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: {
        "enabled": True, "found": True, "error": None, "malicious": 2, "suspicious": 0,
        "harmless": 50, "undetected": 10})

    page = scan(client, "https://secure-login.example.xyz/verify").get_data(as_text=True)

    # 25 (heuristics) + 15 (young certificate + keywords) + 30 (VirusTotal) = 70
    assert "70/100" in page and "High risk" in page


@pytest.mark.parametrize(
    "broken, message",
    [
        ("lookup_dns", "DNS lookup failed unexpectedly."),
        ("check_ssl_certificate", "SSL analysis failed unexpectedly."),
    ],
)
def test_one_failing_lookup_does_not_break_the_report(client, monkeypatch, broken, message):
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: DNS_OK)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: SSL_OK)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: VT_OK)
    monkeypatch.setattr(appmod, broken, boom)

    response = scan(client)
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert message in page
    assert "secret internal detail" not in page
    assert "Security overview" in page


def test_failing_virustotal_is_skipped(client, monkeypatch):
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: DNS_OK)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: SSL_OK)
    monkeypatch.setattr(appmod, "lookup_url", boom)

    response = scan(client)

    assert response.status_code == 200
    assert "VirusTotal reputation" not in response.get_data(as_text=True)


def test_ip_scan_runs_no_dns_or_ssl_jobs(client, monkeypatch):
    monkeypatch.setattr(appmod, "lookup_dns", boom)
    monkeypatch.setattr(appmod, "check_ssl_certificate", boom)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: VT_OK)

    page = scan(client, "http://8.8.8.8/login").get_data(as_text=True)

    assert "not applicable to an IP address" in page
    assert "was not performed" in page


def test_private_ip_triggers_no_lookups_at_all(client, monkeypatch):
    for name in ("lookup_dns", "check_ssl_certificate", "lookup_url"):
        monkeypatch.setattr(appmod, name, boom)

    assert scan(client, "http://192.168.1.5/").status_code == 200


# ---------- Domain age in the app ----------

RDAP_OK = {"enabled": True, "supported": True, "found": True, "domain": "example.com", "created": "2026-12-09",
           "expires": "2027-12-09", "age_days": 3, "age_label": "3 days ago", "registrar": "Example Registrar Inc.",
           "error": None}


def test_new_domain_raises_the_score_and_shows_the_registration(client, monkeypatch):
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: DNS_OK)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: SSL_OK)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: VT_OK)
    monkeypatch.setattr(appmod, "lookup_domain_age", lambda d: RDAP_OK)

    page = scan(client).get_data(as_text=True)

    assert "Domain registered" in page and "2026-12-09" in page and "3 days ago" in page
    assert "Example Registrar Inc." in page
    assert "25/100" in page and "registered only 3 day(s) ago" in page


def test_rdap_runs_alongside_the_other_lookups(client, monkeypatch):
    monkeypatch.setattr(appmod, "lookup_dns", slow(DNS_OK, 0.3))
    monkeypatch.setattr(appmod, "check_ssl_certificate", slow(SSL_OK, 0.3))
    monkeypatch.setattr(appmod, "lookup_url", slow(VT_OK, 0.3))
    monkeypatch.setattr(appmod, "lookup_domain_age", slow(RDAP_OK, 0.3))

    started = time.perf_counter()
    page = scan(client).get_data(as_text=True)

    assert time.perf_counter() - started < 0.75 and "Domain registered" in page


def test_failing_rdap_does_not_break_the_report(client, monkeypatch):
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: DNS_OK)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: SSL_OK)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: VT_OK)
    monkeypatch.setattr(appmod, "lookup_domain_age", boom)

    response = scan(client)
    page = response.get_data(as_text=True)

    assert response.status_code == 200 and "Lookup unavailable" in page and "Security overview" in page
    assert "secret internal detail" not in page


@pytest.mark.parametrize(
    "rdap, text",
    [
        ({"enabled": True, "supported": False, "found": False, "error": None}, "Not available for this domain ending"),
        ({"enabled": True, "supported": True, "found": False, "error": None}, "No registration date published"),
    ],
)
def test_domain_age_messages_when_there_is_no_date(client, monkeypatch, rdap, text):
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: DNS_OK)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: SSL_OK)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: VT_OK)
    monkeypatch.setattr(appmod, "lookup_domain_age", lambda d: rdap)

    page = scan(client).get_data(as_text=True)

    assert text in page and "0/100" in page                 # no penalty without a date


def test_switched_off_rdap_shows_nothing(client, monkeypatch):
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: DNS_OK)
    monkeypatch.setattr(appmod, "check_ssl_certificate", lambda h: SSL_OK)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: VT_OK)

    page = scan(client).get_data(as_text=True)               # tests run with RDAP_ENABLED=0

    assert "Domain registered" not in page


@pytest.mark.parametrize("url", ["http://8.8.8.8/login", "http://192.168.1.5/", "http://localhost/"])
def test_ip_addresses_and_local_hosts_are_never_looked_up(client, monkeypatch, url):
    monkeypatch.setattr(appmod, "lookup_domain_age", boom)
    monkeypatch.setattr(appmod, "lookup_url", lambda u: VT_OK)

    assert scan(client, url).status_code == 200


def test_home_page_discloses_the_domain_lookup(client, monkeypatch):
    assert "domain registration records" not in client.get("/").get_data(as_text=True)

    monkeypatch.setenv("RDAP_ENABLED", "1")
    page = client.get("/").get_data(as_text=True)

    assert "domain registration records" in page and "not the full link" in page
