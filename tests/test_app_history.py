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
    monkeypatch.delenv("PHISHGUARD_HISTORY", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)  # never hit the network
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: {"domain": d, "records": {}, "errors": []})
    monkeypatch.setattr(appmod, "check_ssl_certificate", fake_ssl)
    return appmod.app.test_client()


def test_history_empty_state(client):
    page = client.get("/history").get_data(as_text=True)

    assert "No scans yet" in page


def test_scan_appears_in_history_without_the_url(client):
    client.post("/", data={"url": "https://example.com/secret?token=abc123"})

    page = client.get("/history").get_data(as_text=True)

    assert "example.com" in page
    assert "abc123" not in page
    assert "/secret" not in page


def test_private_ip_scan_is_not_saved(client):
    client.post("/", data={"url": "http://192.168.1.5/"})

    assert "No scans yet" in client.get("/history").get_data(as_text=True)


def test_failed_scan_is_not_saved(client):
    client.post("/", data={"url": "javascript:alert(1)"})

    assert "No scans yet" in client.get("/history").get_data(as_text=True)


def test_clear_history(client):
    client.post("/", data={"url": "https://example.com"})

    response = client.post("/history/clear")

    assert response.status_code == 302
    assert "No scans yet" in client.get("/history").get_data(as_text=True)


def test_clear_rejects_cross_site_requests(client):
    client.post("/", data={"url": "https://example.com"})

    response = client.post("/history/clear", headers={"Origin": "http://evil.example"})

    assert response.status_code == 403
    assert "example.com" in client.get("/history").get_data(as_text=True)


def test_navbar_links_to_history(client):
    assert 'href="/history"' in client.get("/").get_data(as_text=True)
    assert 'href="/history"' in client.post("/", data={"url": "https://example.com"}).get_data(as_text=True)


# ---------- Clear button: real browser behaviour ----------

def clear(client, headers):
    client.post("/", data={"url": "https://example.com"})
    status = client.post("/history/clear", headers=headers).status_code
    still_there = "example.com" in client.get("/history").get_data(as_text=True)

    return status, still_there


def test_same_origin_post_with_null_origin_is_allowed(client):
    # Browsers send "Origin: null" on same-origin POSTs when the referrer
    # policy is "no-referrer". Sec-Fetch-Site tells the truth.
    status, still_there = clear(client, {"Origin": "null", "Sec-Fetch-Site": "same-origin"})

    assert status == 302 and not still_there


def test_clear_allowed_with_matching_origin_only(client):
    status, still_there = clear(client, {"Origin": "http://localhost"})

    assert status == 302 and not still_there


def test_clear_allowed_without_browser_headers(client):
    status, still_there = clear(client, {})

    assert status == 302 and not still_there


@pytest.mark.parametrize(
    "headers",
    [
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},                              # another port/subdomain
        {"Sec-Fetch-Site": "cross-site", "Origin": "http://localhost"},
        {"Origin": "null"},                                           # old browser, cannot verify
        {"Origin": "http://evil.example"},
    ],
)
def test_clear_blocks_everything_else(client, headers):
    status, still_there = clear(client, headers)

    assert status == 403 and still_there


def test_referrer_policy_keeps_origin_for_same_origin_posts(client):
    assert client.get("/").headers["Referrer-Policy"] == "same-origin"


# ---------- History page shows problems ----------

def test_history_page_shows_database_problems(client, tmp_path, monkeypatch):
    from modules import history

    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path))  # unusable database
    client.post("/", data={"url": "https://example.com"})

    page = client.get("/history").get_data(as_text=True)

    assert "History could not be saved or read" in page
    assert "python -m modules.history" in page
    assert history.last_error() in page.replace("&#39;", "'")


def test_history_page_has_no_error_banner_when_healthy(client):
    client.post("/", data={"url": "https://example.com"})

    page = client.get("/history").get_data(as_text=True)

    assert "History could not be saved" not in page


def test_empty_history_explains_what_is_not_saved(client):
    page = client.get("/history").get_data(as_text=True)

    assert "Not saved on purpose" in page and "127.0.0.1" in page


# ---------- The report tells the user whether the scan was saved ----------

def note(client, url):
    page = client.post("/", data={"url": url}).get_data(as_text=True)

    return page


def test_report_says_scan_was_saved(client):
    assert "Saved to scan history" in note(client, "https://example.com")


@pytest.mark.parametrize("url", ["http://127.0.0.1:5000/", "http://192.168.1.5/"])
def test_report_says_why_local_scan_was_not_saved(client, url):
    page = note(client, url)

    assert "Not saved to scan history" in page and "never saved" in page


def test_report_says_when_history_is_off(client, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_HISTORY", "0")

    assert "turned off" in note(client, "https://example.com")


def test_report_says_when_database_fails(client, tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path))

    page = note(client, "https://example.com")

    assert "could not be written" in page and "Security Overview" in page
