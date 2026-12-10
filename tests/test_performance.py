import time

import dns.exception
import dns.resolver
import pytest

from modules import dns_lookup, ssl_checker
from modules.cache import TTLCache


# ---------------------------------------------------------------------------
# TTLCache
# ---------------------------------------------------------------------------

def test_cache_returns_independent_copies():
    cache = TTLCache(ttl=60)
    cache.set("k", {"list": [1, 2]})

    first = cache.get("k")
    first["list"].append(3)

    assert cache.get("k") == {"list": [1, 2]}


def test_cache_entries_expire():
    cache = TTLCache(ttl=-1)
    cache.set("k", 1)

    assert cache.get("k") is None


def test_cache_is_bounded_and_clearable():
    cache = TTLCache(ttl=60, max_entries=3)

    for i in range(6):
        cache.set(i, i)

    assert sum(cache.get(i) is not None for i in range(6)) == 3
    assert cache.get(5) == 5

    cache.clear()
    assert cache.get(5) is None


def test_cache_miss_is_none():
    assert TTLCache(ttl=60).get("missing") is None


# ---------------------------------------------------------------------------
# DNS: parallel queries + cache
# ---------------------------------------------------------------------------

class Rdata:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class MxRdata:
    preference = 0

    class exchange:
        @staticmethod
        def to_text():
            return "."


class TxtRdata:
    strings = [b"v=spf1 ", b"-all"]


def fake_resolver(behaviour, delay=0.0, calls=None):
    class FakeResolver:
        def resolve(self, domain, record_type):
            if calls is not None:
                calls.append(record_type)

            time.sleep(delay)
            result = behaviour(domain, record_type)

            if isinstance(result, Exception):
                raise result

            return result

    return FakeResolver


def normal(domain, record_type):
    return {
        "A": [Rdata("203.0.113.9")],
        "AAAA": [Rdata("2001:db8::1")],
        "MX": [MxRdata()],
        "NS": [Rdata("ns1.example.net.")],
        "TXT": [TxtRdata()],
    }[record_type]


def test_dns_records_are_parsed(monkeypatch):
    monkeypatch.setattr(dns_lookup.dns.resolver, "Resolver", fake_resolver(normal))

    result = dns_lookup.lookup_dns("example.com")

    assert result["records"] == {
        "A": ["203.0.113.9"],
        "AAAA": ["2001:db8::1"],
        "MX": ["0 ."],
        "NS": ["ns1.example.net."],
        "TXT": ["v=spf1 -all"],
    }
    assert result["errors"] == []


def test_dns_queries_run_in_parallel(monkeypatch):
    monkeypatch.setattr(dns_lookup.dns.resolver, "Resolver", fake_resolver(normal, delay=0.25))

    started = time.perf_counter()
    dns_lookup.lookup_dns("example.com")
    elapsed = time.perf_counter() - started

    assert elapsed < 0.8  # sequential would take 5 x 0.25 = 1.25 s


def test_no_answer_is_not_an_error(monkeypatch):
    monkeypatch.setattr(
        dns_lookup.dns.resolver, "Resolver",
        fake_resolver(lambda d, t: dns.resolver.NoAnswer() if t == "AAAA" else normal(d, t)),
    )

    result = dns_lookup.lookup_dns("example.com")

    assert result["records"]["AAAA"] == [] and result["errors"] == []


def test_nxdomain_gives_one_clear_message(monkeypatch):
    monkeypatch.setattr(
        dns_lookup.dns.resolver, "Resolver",
        fake_resolver(lambda d, t: dns.resolver.NXDOMAIN()),
    )

    result = dns_lookup.lookup_dns("nope.invalid")

    assert result["errors"] == ["Domain does not exist (NXDOMAIN)."]
    assert all(values == [] for values in result["records"].values())


def test_partial_failures_are_reported_in_order(monkeypatch):
    def behaviour(domain, record_type):
        if record_type == "MX":
            return dns.exception.Timeout()
        if record_type == "NS":
            return dns.resolver.NoNameservers()
        return normal(domain, record_type)

    monkeypatch.setattr(dns_lookup.dns.resolver, "Resolver", fake_resolver(behaviour))

    result = dns_lookup.lookup_dns("example.com")

    assert result["errors"] == [
        "MX: DNS query timed out.",
        "NS: no nameserver could answer the query.",
    ]
    assert result["records"]["A"] == ["203.0.113.9"]


def test_unexpected_errors_do_not_leak_details(monkeypatch):
    monkeypatch.setattr(
        dns_lookup.dns.resolver, "Resolver",
        fake_resolver(lambda d, t: RuntimeError("secret internal detail")),
    )

    result = dns_lookup.lookup_dns("example.com")

    assert result["errors"] == [f"{t}: lookup failed (RuntimeError)." for t in dns_lookup.RECORD_TYPES]
    assert "secret" not in str(result)


def test_clean_dns_results_are_cached(monkeypatch):
    calls = []
    monkeypatch.setattr(dns_lookup.dns.resolver, "Resolver", fake_resolver(normal, calls=calls))

    first = dns_lookup.lookup_dns("Example.com")
    second = dns_lookup.lookup_dns("example.com.")  # case and trailing dot ignored

    assert len(calls) == 5 and first == second

    second["records"]["A"].append("tampered")
    assert dns_lookup.lookup_dns("example.com")["records"]["A"] == ["203.0.113.9"]


def test_dns_results_with_errors_are_not_cached(monkeypatch):
    calls = []
    behaviour = lambda d, t: dns.exception.Timeout() if t == "MX" else normal(d, t)
    monkeypatch.setattr(dns_lookup.dns.resolver, "Resolver", fake_resolver(behaviour, calls=calls))

    dns_lookup.lookup_dns("example.com")
    dns_lookup.lookup_dns("example.com")

    assert len(calls) == 10


# ---------------------------------------------------------------------------
# SSL cache
# ---------------------------------------------------------------------------

def counting_ssl(monkeypatch, **fields):
    calls = []

    def fake(domain):
        calls.append(domain)
        return {"domain": domain, "valid": False, "blocked": False, "errors": [], **fields}

    monkeypatch.setattr(ssl_checker, "_check_uncached", fake)
    return calls


def test_valid_certificate_is_cached(monkeypatch):
    calls = counting_ssl(monkeypatch, valid=True)

    ssl_checker.check_ssl_certificate("Example.com")
    result = ssl_checker.check_ssl_certificate("example.com.")

    assert len(calls) == 1 and result["valid"] is True


def test_blocked_target_is_cached(monkeypatch):
    calls = counting_ssl(monkeypatch, blocked=True)

    ssl_checker.check_ssl_certificate("localhost")
    ssl_checker.check_ssl_certificate("localhost")

    assert len(calls) == 1


def test_failures_are_retried_not_cached(monkeypatch):
    calls = counting_ssl(monkeypatch, errors=["Connection timed out."])

    ssl_checker.check_ssl_certificate("flaky.example.com")
    ssl_checker.check_ssl_certificate("flaky.example.com")

    assert len(calls) == 2
