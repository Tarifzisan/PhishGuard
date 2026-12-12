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
