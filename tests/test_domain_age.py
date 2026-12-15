import json
from datetime import datetime, timedelta, timezone

import pytest
import requests

from modules import domain_age
from modules.ssl_checker import BlockedTargetError

BOOTSTRAP = {
    "services": [
        [["com", "net"], ["http://insecure.test/com/", "https://rdap.registry-a.test/com/v1/"]],
        [["xyz"], ["https://rdap.registry-b.test/"]],
        [["xn--p1ai"], ["https://rdap.registry-c.test/"]],
    ]
}


class FakeResponse:
    def __init__(self, status=200, body=None, headers=None, raw=None):
        self.status_code = status
        self.headers = headers or {}
        self._raw = raw if raw is not None else json.dumps(body if body is not None else {}).encode()
        self.closed = False

    def iter_content(self, size):
        for i in range(0, len(self._raw), size):
            yield self._raw[i:i + size]

    def close(self):
        self.closed = True


def days_ago(n):
    return (datetime.now(timezone.utc) - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")


def rdap_body(created_days=3, registrar="Example Registrar Inc."):
    body = {
        "objectClassName": "domain",
        "ldhName": "example.com",
        "events": [
            {"eventAction": "registration", "eventDate": days_ago(created_days)},
            {"eventAction": "expiration", "eventDate": "2027-12-09T10:00:00Z"},
            {"eventAction": "last changed", "eventDate": days_ago(1)},
        ],
        "entities": [
            {"objectClassName": "entity", "roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Desk"]]]},
            {"objectClassName": "entity", "roles": ["registrar"],
             "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]]]},
        ],
    }
    return body


@pytest.fixture(autouse=True)
def network(monkeypatch):
    """Every test starts with RDAP on, public hosts, and a recording fake network."""
    monkeypatch.setenv("RDAP_ENABLED", "1")
    monkeypatch.setattr(domain_age, "_resolve_public_addresses", lambda host: ["203.0.113.5"])


class Net:
    def __init__(self, monkeypatch, domain_response=None, bootstrap=BOOTSTRAP):
        self.calls = []
        self.domain_response = domain_response or (lambda url: FakeResponse(200, rdap_body()))
        self.bootstrap = bootstrap
        monkeypatch.setattr(domain_age.requests, "get", self.get)

    def get(self, url, headers=None, timeout=None, allow_redirects=None, stream=None):
        self.calls.append({"url": url, "headers": headers, "timeout": timeout,
                           "allow_redirects": allow_redirects, "stream": stream})

        if url == domain_age.BOOTSTRAP_URL:
            return FakeResponse(200, self.bootstrap)

        return self.domain_response(url)


@pytest.fixture
def net(monkeypatch):
    return Net(monkeypatch)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------

def test_new_domain_is_found(net):
    result = domain_age.lookup_domain_age("example.com")

    assert result["found"] and result["supported"] and result["error"] is None
    assert result["age_days"] == 3 and result["age_label"] == "3 days ago"
    assert result["created"] == days_ago(3)[:10] and result["expires"] == "2027-12-09"
    assert result["registrar"] == "Example Registrar Inc."          # not the abuse contact


def test_request_is_built_safely(net):
    domain_age.lookup_domain_age("Example.COM")

    bootstrap, query = net.calls

    assert query["url"] == "https://rdap.registry-a.test/com/v1/domain/example.com"   # https server chosen
    assert "application/rdap+json" in query["headers"]["Accept"] and "PhishGuard" in query["headers"]["User-Agent"]
    assert query["timeout"] == domain_age.REQUEST_TIMEOUT
    assert query["allow_redirects"] is False and query["stream"] is True


def test_only_the_domain_is_sent_never_a_link(net):
    domain_age.lookup_domain_age("example.com")

    assert all("login" not in c["url"] and "?" not in c["url"] for c in net.calls)


def test_punycode_ending_is_supported(monkeypatch):
    net = Net(monkeypatch)
    result = domain_age.lookup_domain_age("example.xn--p1ai")

    assert result["found"] and net.calls[-1]["url"].startswith("https://rdap.registry-c.test/domain/")


# ---------------------------------------------------------------------------
# Not available / not found
# ---------------------------------------------------------------------------

def test_ending_without_rdap_is_unsupported_and_asks_nobody(net):
    result = domain_age.lookup_domain_age("example.bd")

    assert result["supported"] is False and result["found"] is False and result["error"] is None
    assert len(net.calls) == 1                                   # only the bootstrap list


def test_unregistered_domain_gives_no_error(monkeypatch):
    Net(monkeypatch, domain_response=lambda url: FakeResponse(404))

    result = domain_age.lookup_domain_age("not-registered-anywhere.com")

    assert result["found"] is False and result["error"] is None and result["supported"]


def test_answer_without_a_creation_date_is_not_found(monkeypatch):
    Net(monkeypatch, domain_response=lambda url: FakeResponse(200, {"events": [{"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}]}))

    assert domain_age.lookup_domain_age("example.com")["found"] is False


@pytest.mark.parametrize("stamp", ["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.123Z", "2026-01-01T05:30:00+05:30", "2026-01-01T00:00:00", "2026-01-01"])
def test_date_formats(monkeypatch, stamp):
    body = {"events": [{"eventAction": "registration", "eventDate": stamp}]}
    Net(monkeypatch, domain_response=lambda url: FakeResponse(200, body))

    result = domain_age.lookup_domain_age("example.com")

    assert result["found"] and result["created"] == "2026-01-01" and result["age_days"] >= 0


def test_creation_date_in_the_future_counts_as_zero_days(monkeypatch):
    body = {"events": [{"eventAction": "registration", "eventDate": "2099-01-01T00:00:00Z"}]}
    Net(monkeypatch, domain_response=lambda url: FakeResponse(200, body))

    assert domain_age.lookup_domain_age("example.com")["age_days"] == 0


def test_garbled_date_is_not_found(monkeypatch):
    body = {"events": [{"eventAction": "registration", "eventDate": "yesterday-ish"}]}
    Net(monkeypatch, domain_response=lambda url: FakeResponse(200, body))

    assert domain_age.lookup_domain_age("example.com")["found"] is False


def test_missing_registrar_is_fine(monkeypatch):
    body = {"events": [{"eventAction": "registration", "eventDate": days_ago(5)}], "entities": "nonsense"}
    Net(monkeypatch, domain_response=lambda url: FakeResponse(200, body))

    result = domain_age.lookup_domain_age("example.com")

    assert result["found"] and result["registrar"] is None


# ---------------------------------------------------------------------------
# Failures never raise and never leak details
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "make",
    [
        lambda url: FakeResponse(500),
        lambda url: FakeResponse(429),
        lambda url: FakeResponse(200, raw=b"<html>not json</html>"),
        lambda url: (_ for _ in ()).throw(requests.Timeout("secret internal detail")),
        lambda url: (_ for _ in ()).throw(requests.ConnectionError("secret internal detail")),
    ],
)
def test_failures_become_a_generic_error(monkeypatch, make):
    Net(monkeypatch, domain_response=make)

    result = domain_age.lookup_domain_age("example.com")

    assert result["error"] == domain_age.GENERIC_ERROR and result["found"] is False
    assert "secret" not in json.dumps(result)


def test_bootstrap_failure_is_an_error(monkeypatch):
    net = Net(monkeypatch, bootstrap={"services": []})

    assert domain_age.lookup_domain_age("example.com")["error"] == domain_age.GENERIC_ERROR
    assert len(net.calls) == 1


def test_errors_are_not_cached(monkeypatch):
    net = Net(monkeypatch, domain_response=lambda url: FakeResponse(500))

    domain_age.lookup_domain_age("example.com")
    domain_age.lookup_domain_age("example.com")

    assert sum(1 for c in net.calls if "/domain/" in c["url"]) == 2


# ---------------------------------------------------------------------------
# Safety rails
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["", None, "localhost", "a b.com", "../etc/passwd", "evil.com/../../x", "a..com", "-a.com", "exa mple.com", "x.com?y=1", "http://x.com", "a" * 300 + ".com"])
def test_invalid_domains_are_never_sent_anywhere(net, bad):
    result = domain_age.lookup_domain_age(bad)

    assert result["error"] == domain_age.GENERIC_ERROR and net.calls == []


def test_private_registry_host_is_refused(monkeypatch):
    net = Net(monkeypatch)

    def refuse(host):
        raise BlockedTargetError("private")

    monkeypatch.setattr(domain_age, "_resolve_public_addresses", refuse)

    result = domain_age.lookup_domain_age("example.com")

    assert result["error"] == domain_age.GENERIC_ERROR and net.calls == []


def test_redirects_are_followed_and_checked(monkeypatch):
    def redirect(url):
        if "registry-a.test" in url:
            return FakeResponse(302, headers={"Location": "https://other.registry.test/domain/example.com"})
        return FakeResponse(200, rdap_body())

    net = Net(monkeypatch, domain_response=redirect)

    result = domain_age.lookup_domain_age("example.com")

    assert result["found"] and net.calls[-1]["url"] == "https://other.registry.test/domain/example.com"


def test_redirect_to_plain_http_is_refused(monkeypatch):
    Net(monkeypatch, domain_response=lambda url: FakeResponse(302, headers={"Location": "http://other.test/x"}))

    assert domain_age.lookup_domain_age("example.com")["error"] == domain_age.GENERIC_ERROR


def test_redirect_to_an_internal_host_is_refused(monkeypatch):
    seen = []

    def resolve(host):
        seen.append(host)

        if host == "internal.test":
            raise BlockedTargetError("private")

        return ["203.0.113.5"]

    monkeypatch.setattr(domain_age, "_resolve_public_addresses", resolve)
    net = Net(monkeypatch, domain_response=lambda url: FakeResponse(307, headers={"Location": "https://internal.test/secret"}))

    result = domain_age.lookup_domain_age("example.com")

    assert result["error"] == domain_age.GENERIC_ERROR
    assert "internal.test" in seen and all("internal.test" not in c["url"] for c in net.calls)


def test_redirect_loops_stop(monkeypatch):
    net = Net(monkeypatch, domain_response=lambda url: FakeResponse(302, headers={"Location": url}))

    assert domain_age.lookup_domain_age("example.com")["error"] == domain_age.GENERIC_ERROR
    assert len([c for c in net.calls if "/domain/" in c["url"]]) == domain_age.MAX_REDIRECTS + 1


def test_redirect_without_location_is_an_error(monkeypatch):
    Net(monkeypatch, domain_response=lambda url: FakeResponse(302))

    assert domain_age.lookup_domain_age("example.com")["error"] == domain_age.GENERIC_ERROR


def test_huge_responses_are_rejected(monkeypatch):
    Net(monkeypatch, domain_response=lambda url: FakeResponse(200, raw=b"{" + b" " * (domain_age.MAX_RESPONSE_BYTES + 10) + b"}"))

    assert domain_age.lookup_domain_age("example.com")["error"] == domain_age.GENERIC_ERROR


# ---------------------------------------------------------------------------
# Cache and switch
# ---------------------------------------------------------------------------

def test_results_and_the_registry_list_are_cached(net):
    domain_age.lookup_domain_age("one.com")
    domain_age.lookup_domain_age("ONE.com")
    domain_age.lookup_domain_age("two.com")

    urls = [c["url"] for c in net.calls]

    assert urls.count(domain_age.BOOTSTRAP_URL) == 1            # list fetched once for both domains
    assert sum("/domain/" in u for u in urls) == 2              # one.com asked once


def test_cached_copy_cannot_be_changed_by_callers(net):
    first = domain_age.lookup_domain_age("one.com")
    first["age_days"] = 99999

    assert domain_age.lookup_domain_age("one.com")["age_days"] == 3


def test_unsupported_endings_are_cached(net):
    domain_age.lookup_domain_age("example.bd")
    domain_age.lookup_domain_age("example.bd")

    assert len(net.calls) == 1


def test_can_be_switched_off(monkeypatch):
    net = Net(monkeypatch)
    monkeypatch.setenv("RDAP_ENABLED", "0")

    result = domain_age.lookup_domain_age("example.com")

    assert result["enabled"] is False and result["found"] is False and net.calls == []


@pytest.mark.parametrize("days, label", [(0, "today"), (1, "1 day ago"), (3, "3 days ago"), (59, "59 days ago"),
                                         (60, "2 months ago"), (400, "13 months ago"), (729, "24 months ago"),
                                         (730, "2 years ago"), (4000, "10 years ago")])
def test_age_labels(days, label):
    assert domain_age.age_label(days) == label
