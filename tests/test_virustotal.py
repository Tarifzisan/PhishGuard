import pytest
import requests

from modules import virustotal as vt

URL = "https://example.com/path"


class FakeResponse:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def ok_payload(malicious=3, suspicious=1):
    return {
        "data": {
            "id": "a" * 64,
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": 60,
                    "undetected": 20,
                    "timeout": 0,
                },
                "last_analysis_date": 1_700_000_000,
            },
        }
    }


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    vt._cache.clear()
    vt._request_times.clear()
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    monkeypatch.setenv("VIRUSTOTAL_RATE_LIMIT_PER_MIN", "4")


def patch_get(monkeypatch, response=None, exc=None):
    calls = []

    def fake_get(url, headers=None, timeout=None):
        calls.append({"url": url, "headers": headers, "timeout": timeout})
        if exc:
            raise exc
        return response

    monkeypatch.setattr(vt.requests, "get", fake_get)
    return calls


def test_disabled_without_api_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY")
    calls = patch_get(monkeypatch, FakeResponse(200, ok_payload()))

    result = vt.lookup_url(URL)

    assert result["enabled"] is False
    assert calls == []


def test_found_parses_stats_and_sends_key(monkeypatch):
    calls = patch_get(monkeypatch, FakeResponse(200, ok_payload(malicious=3, suspicious=1)))

    result = vt.lookup_url(URL)

    assert result["enabled"] and result["found"] and result["error"] is None
    assert (result["malicious"], result["suspicious"]) == (3, 1)
    assert (result["harmless"], result["undetected"]) == (60, 20)
    assert "2023-11-14" in result["last_analysis_date"]
    assert result["permalink"] == "https://www.virustotal.com/gui/url/" + "a" * 64

    assert calls[0]["headers"]["x-apikey"] == "test-key"
    assert calls[0]["url"].endswith(vt.url_id(URL))
    assert calls[0]["timeout"] == vt.REQUEST_TIMEOUT


def test_not_found(monkeypatch):
    patch_get(monkeypatch, FakeResponse(404))

    result = vt.lookup_url(URL)

    assert result["enabled"] and not result["found"] and result["error"] is None


@pytest.mark.parametrize(
    "response, exc, expected",
    [
        (FakeResponse(401), None, "rejected the API key"),
        (FakeResponse(403), None, "rejected the API key"),
        (FakeResponse(429), None, "quota"),
        (FakeResponse(500), None, "HTTP 500"),
        (FakeResponse(200, None), None, "unexpected response"),
        (FakeResponse(200, {"nope": 1}), None, "unexpected response"),
        (None, requests.Timeout(), "timed out"),
        (None, requests.ConnectionError(), "Could not reach"),
    ],
)
def test_errors_are_returned_not_raised(monkeypatch, response, exc, expected):
    patch_get(monkeypatch, response, exc)

    result = vt.lookup_url(URL)

    assert expected in result["error"]
    assert result["found"] is False


def test_result_is_cached(monkeypatch):
    calls = patch_get(monkeypatch, FakeResponse(200, ok_payload()))

    first = vt.lookup_url(URL)
    second = vt.lookup_url(URL)

    assert len(calls) == 1
    assert first["cached"] is False and second["cached"] is True
    assert second["malicious"] == 3


def test_errors_are_not_cached(monkeypatch):
    calls = patch_get(monkeypatch, FakeResponse(500))

    vt.lookup_url(URL)
    vt.lookup_url(URL)

    assert len(calls) == 2


def test_rate_limit_blocks_extra_requests(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_RATE_LIMIT_PER_MIN", "2")
    calls = patch_get(monkeypatch, FakeResponse(200, ok_payload()))

    vt.lookup_url("https://a.example.com")
    vt.lookup_url("https://b.example.com")
    third = vt.lookup_url("https://c.example.com")

    assert len(calls) == 2
    assert "rate limit" in third["error"]


def test_fragment_is_not_sent(monkeypatch):
    calls = patch_get(monkeypatch, FakeResponse(404))

    vt.lookup_url("https://example.com/#secret-token")

    assert calls[0]["url"].endswith(vt.url_id("https://example.com/"))


def test_url_id_has_no_padding():
    identifier = vt.url_id("https://example.com/")

    assert "=" not in identifier and "/" not in identifier and "+" not in identifier


def test_permalink_ignores_non_sha256_ids(monkeypatch):
    payload = ok_payload()
    payload["data"]["id"] = "javascript:alert(1)"
    patch_get(monkeypatch, FakeResponse(200, payload))

    assert vt.lookup_url(URL)["permalink"] is None


@pytest.mark.parametrize(
    "result, expected",
    [
        ({"url": "https://example.com", "ip_type": "Domain Name"}, True),
        ({"url": "http://8.8.8.8", "ip_type": "Public (Global) IP"}, True),
        ({"url": "http://192.168.1.1", "ip_type": "Private IP"}, False),
        ({"url": "http://127.0.0.1", "ip_type": "Loopback IP"}, False),
        ({"url": "http://169.254.1.1", "ip_type": "Link-local IP"}, False),
        ({"error": "x"}, False),
        (None, False),
    ],
)
def test_should_check_virustotal(result, expected):
    assert vt.should_check_virustotal(result) is expected
