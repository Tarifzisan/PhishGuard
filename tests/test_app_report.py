import re

import pytest

import app as appmod


def fake_ssl(host):
    return {
        "domain": host, "valid": False, "issuer": None, "subject": None,
        "valid_from": None, "valid_until": None, "days_remaining": None,
        "certificate_age_days": None, "hostname_match": False,
        "expiry_status": "Unknown", "tls_version": None, "san_domains": [],
        "chain_length": None, "chain_available": False, "resolved_ip": None,
        "blocked": False, "errors": ["offline test"],
    }


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)  # never hit the network
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: {"domain": d, "records": {}, "errors": []})
    monkeypatch.setattr(appmod, "check_ssl_certificate", fake_ssl)
    return appmod.app.test_client()


def scan(client, url="https://example.com/a?x=1&y=2"):
    return client.post("/", data={"url": url}).get_data(as_text=True)


def report_link(page):
    match = re.search(r'href="(/report/[A-Za-z0-9_-]+)"', page)
    return match.group(1) if match else None


def test_result_page_has_download_link(client):
    assert report_link(scan(client)) is not None


def test_download_returns_a_pdf_attachment(client):
    link = report_link(scan(client))

    response = client.get(link)

    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")
    assert response.headers["Content-Disposition"].startswith('attachment; filename="phishguard-report-example.com-')
    assert response.headers["Cache-Control"] == "no-store"


def test_ip_scan_report_downloads(client):
    link = report_link(scan(client, "http://8.8.8.8/login"))

    assert client.get(link).data.startswith(b"%PDF")


def test_failed_scan_has_no_download_link(client):
    assert report_link(scan(client, "javascript:alert(1)")) is None


@pytest.mark.parametrize("path", ["/report/" + "A" * 22, "/report/short", "/report/..%2F..%2Fetc%2Fpasswd"])
def test_unknown_or_bad_tokens_return_404(client, path):
    assert client.get(path).status_code == 404


def test_expired_report_returns_404(client, monkeypatch):
    from modules import report

    link = report_link(scan(client))
    monkeypatch.setattr(report, "REPORT_TTL", -1)
    report._store.clear()

    assert client.get(link).status_code == 404


def test_each_scan_gets_its_own_token(client):
    assert report_link(scan(client)) != report_link(scan(client))
