import pytest

import app as appmod
from modules import ratelimit


def fake_ssl(host):
    return {"domain": host, "valid": False, "issuer": None, "subject": None, "valid_from": None,
            "valid_until": None, "days_remaining": None, "certificate_age_days": None,
            "hostname_match": False, "expiry_status": "Unknown", "tls_version": None,
            "san_domains": [], "chain_length": None, "chain_available": False,
            "resolved_ip": None, "blocked": False, "errors": ["offline test"]}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: {"domain": d, "records": {}, "errors": []})
    monkeypatch.setattr(appmod, "check_ssl_certificate", fake_ssl)
    return appmod.app.test_client()


def enable_limits(monkeypatch, per_min=3, per_hour=60):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "1")
    monkeypatch.setenv("RATE_LIMIT_SCAN_PER_MIN", str(per_min))
    monkeypatch.setenv("RATE_LIMIT_SCAN_PER_HOUR", str(per_hour))
    ratelimit.limiter.reset()


def scan(client, ip="1.1.1.1", url="https://example.com"):
    return client.post("/", data={"url": url}, headers={"X-Forwarded-For": ip})


# ---------------------------------------------------------------------------
# Rate limiting through the real app
# ---------------------------------------------------------------------------

def test_scans_are_limited_per_minute(client, monkeypatch):
    enable_limits(monkeypatch, per_min=3)

    codes = [scan(client).status_code for _ in range(5)]

    assert codes == [200, 200, 200, 429, 429]


def test_blocked_response_is_a_friendly_page_with_retry_after(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    scan(client)

    response = scan(client)
    page = response.get_data(as_text=True)

    assert response.status_code == 429
    assert 1 <= int(response.headers["Retry-After"]) <= 60
    assert "Too many requests" in page and "seconds" in page
    assert "Traceback" not in page and "Content-Security-Policy" in response.headers


def test_blocked_scan_does_no_work_and_saves_nothing(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    scan(client)

    def boom(*args, **kwargs):
        raise AssertionError("lookups must not run for a blocked request")

    for name in ("analyze_url", "lookup_dns", "check_ssl_certificate", "lookup_url", "save_scan"):
        monkeypatch.setattr(appmod, name, boom)

    assert scan(client).status_code == 429


def test_different_visitors_have_separate_limits(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)

    assert scan(client, ip="1.1.1.1").status_code == 200
    assert scan(client, ip="1.1.1.1").status_code == 429
    assert scan(client, ip="2.2.2.2").status_code == 200


def test_faking_the_forwarded_header_does_not_bypass_the_limit(client, monkeypatch):
    # One trusted proxy appends the REAL address at the end; values the client
    # put in front of it must be ignored.
    enable_limits(monkeypatch, per_min=1)

    assert scan(client, ip="fake-1, 3.3.3.3").status_code == 200
    assert scan(client, ip="fake-2, 3.3.3.3").status_code == 429
    assert scan(client, ip="fake-3, 3.3.3.3").status_code == 429


def test_hourly_limit_applies(client, monkeypatch):
    enable_limits(monkeypatch, per_min=100, per_hour=2)

    assert [scan(client).status_code for _ in range(3)] == [200, 200, 429]


def test_limits_can_be_switched_off(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "0")

    assert [scan(client).status_code for _ in range(5)] == [200] * 5


def test_nonsense_limit_settings_fall_back_to_defaults(client, monkeypatch):
    enable_limits(monkeypatch)
    monkeypatch.setenv("RATE_LIMIT_SCAN_PER_MIN", "lots")

    assert [scan(client).status_code for _ in range(6)] == [200] * 6      # default is 6 per minute
    assert scan(client).status_code == 429


def test_report_and_history_pages_are_limited_too(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "1")
    ratelimit.limiter.reset()

    assert [client.get("/history").status_code for _ in range(61)][-2:] == [200, 429]
    assert client.get("/report/" + "A" * 22).status_code in (404, 429)


def test_get_pages_are_not_counted_as_scans(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)

    for _ in range(5):
        assert client.get("/").status_code == 200

    assert scan(client).status_code == 200


# ---------------------------------------------------------------------------
# healthz and favicon
# ---------------------------------------------------------------------------

def test_healthz(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)

    for _ in range(10):                                  # never rate limited
        response = client.get("/healthz")
        assert response.status_code == 200 and response.get_data(as_text=True).strip() == "ok"

    assert "no-store" in response.headers["Cache-Control"]


def test_favicon_is_served(client):
    ico = client.get("/favicon.ico")
    svg = client.get("/static/favicon.svg")

    assert ico.status_code == 200 and len(ico.data) > 100 and ico.data[:4] == b"\x00\x00\x01\x00"
    assert svg.status_code == 200 and b"<svg" in svg.data
    assert 'rel="icon"' in client.get("/").get_data(as_text=True)


# ---------------------------------------------------------------------------
# Error pages
# ---------------------------------------------------------------------------

def test_unknown_page_gets_a_friendly_404(client):
    response = client.get("/no-such-page")
    page = response.get_data(as_text=True)

    assert response.status_code == 404
    assert "Page not found" in page and "Error 404" in page and 'href="/"' in page
    assert "Content-Security-Policy" in response.headers and "no-store" in response.headers["Cache-Control"]


def test_expired_report_explains_itself(client):
    page = client.get("/report/" + "A" * 22).get_data(as_text=True)

    assert "This report has expired" in page


def test_direct_visit_to_a_post_only_address_gets_405(client):
    response = client.get("/history/clear")

    assert response.status_code == 405 and "Not available here" in response.get_data(as_text=True)


def test_oversized_request_gets_413(client):
    response = client.post("/", data={"url": "a" * 20000})

    assert response.status_code == 413 and "Request too large" in response.get_data(as_text=True)


def test_unexpected_crash_shows_no_details(client, monkeypatch):
    def boom(url):
        raise RuntimeError("secret internal detail /etc/passwd")

    monkeypatch.setattr(appmod, "analyze_url", boom)

    response = client.post("/", data={"url": "https://example.com"})
    page = response.get_data(as_text=True)

    assert response.status_code == 500
    assert "Something went wrong" in page
    assert "secret internal detail" not in page and "RuntimeError" not in page and "Traceback" not in page


def test_error_pages_use_the_site_layout(client):
    page = client.get("/no-such-page").get_data(as_text=True)

    assert "site-header" in page and "theme.js" in page and "<title>Page not found | PhishGuard</title>" in page


# ---------------------------------------------------------------------------
# Which address identifies a visitor (Render: CF-Connecting-IP)
# ---------------------------------------------------------------------------

def post(client, headers):
    return client.post("/", data={"url": "https://example.com"}, headers=headers).status_code


def test_on_render_the_cloudflare_header_identifies_the_visitor(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    monkeypatch.setenv("RENDER", "true")

    # Same visitor, but the proxy chain shows a different address every time
    assert post(client, {"CF-Connecting-IP": "5.5.5.5", "X-Forwarded-For": "5.5.5.5, 10.0.0.1"}) == 200
    assert post(client, {"CF-Connecting-IP": "5.5.5.5", "X-Forwarded-For": "5.5.5.5, 10.0.0.2"}) == 429
    assert post(client, {"CF-Connecting-IP": "5.5.5.5", "X-Forwarded-For": "5.5.5.5, 10.0.0.3"}) == 429


def test_other_visitors_are_not_affected_on_render(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    monkeypatch.setenv("RENDER", "true")

    assert post(client, {"CF-Connecting-IP": "5.5.5.5"}) == 200
    assert post(client, {"CF-Connecting-IP": "6.6.6.6"}) == 200


def test_cloudflare_header_is_ignored_when_not_on_render(client, monkeypatch):
    # Anywhere else a visitor could add this header themselves to dodge the limit.
    enable_limits(monkeypatch, per_min=1)

    assert post(client, {"CF-Connecting-IP": "7.7.7.7", "X-Forwarded-For": "9.9.9.9"}) == 200
    assert post(client, {"CF-Connecting-IP": "8.8.4.4", "X-Forwarded-For": "9.9.9.9"}) == 429


@pytest.mark.parametrize("bad", ["", "not-an-ip", "999.1.1.1", "<script>", "1.1.1.1; DROP"])
def test_invalid_header_values_fall_back_to_the_proxy_chain(client, monkeypatch, bad):
    enable_limits(monkeypatch, per_min=1)
    monkeypatch.setenv("RENDER", "true")

    assert post(client, {"CF-Connecting-IP": bad, "X-Forwarded-For": "4.4.4.4"}) == 200
    assert post(client, {"CF-Connecting-IP": bad, "X-Forwarded-For": "4.4.4.4"}) == 429


def test_true_client_ip_is_the_second_choice(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    monkeypatch.setenv("RENDER", "true")

    assert post(client, {"True-Client-IP": "5.5.5.5"}) == 200
    assert post(client, {"True-Client-IP": "5.5.5.5"}) == 429


def test_custom_header_can_be_chosen(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    monkeypatch.setenv("CLIENT_IP_HEADER", "X-Real-IP")

    assert post(client, {"X-Real-IP": "5.5.5.5"}) == 200
    assert post(client, {"X-Real-IP": "5.5.5.5"}) == 429
    assert post(client, {"X-Real-IP": "6.6.6.6"}) == 200


def test_ipv6_visitors_share_one_limit_per_64_block(client, monkeypatch):
    enable_limits(monkeypatch, per_min=1)
    monkeypatch.setenv("RENDER", "true")

    assert post(client, {"CF-Connecting-IP": "2001:db8:aaaa:1::1"}) == 200
    assert post(client, {"CF-Connecting-IP": "2001:db8:aaaa:1:ffff::9"}) == 429   # same /64
    assert post(client, {"CF-Connecting-IP": "2001:db8:aaaa:2::1"}) == 200        # different /64


# ---------------------------------------------------------------------------
# /whoami debug page
# ---------------------------------------------------------------------------

def test_whoami_is_hidden_by_default(client):
    assert client.get("/whoami").status_code == 404


def test_whoami_shows_what_the_server_sees_when_enabled(client, monkeypatch):
    monkeypatch.setenv("SHOW_CLIENT_INFO", "1")
    monkeypatch.setenv("RENDER", "true")

    response = client.get("/whoami", headers={"CF-Connecting-IP": "5.5.5.5", "X-Forwarded-For": "5.5.5.5, 10.0.0.1"})
    data = response.get_json()

    assert response.status_code == 200 and "no-store" in response.headers["Cache-Control"]
    assert data["client_ip_used_for_limits"] == "5.5.5.5" and data["taken_from"] == "CF-Connecting-IP"
    assert data["x_forwarded_for"] == "5.5.5.5, 10.0.0.1" and data["running_on_render"] is True
    assert isinstance(data["process_id"], int)


def test_whoami_only_turns_on_with_exactly_1(client, monkeypatch):
    monkeypatch.setenv("SHOW_CLIENT_INFO", "true")

    assert client.get("/whoami").status_code == 404
