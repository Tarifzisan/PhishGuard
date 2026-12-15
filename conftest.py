# Its presence makes pytest add the project root to sys.path, so
# `from modules.analyzer import ...` works in tests/.

import pytest


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """No cached lookups or rate-limit counters may leak from one test into another."""
    from modules import dns_lookup, domain_age, ratelimit, ssl_checker

    dns_lookup._cache.clear()
    ssl_checker._cache.clear()
    domain_age._cache.clear()
    domain_age._short_cache.clear()
    domain_age._bootstrap_cache.clear()
    ratelimit.limiter.reset()

    # Tests send many scans from one address; rate-limit tests turn this back on.
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "0")
    monkeypatch.setenv("RDAP_ENABLED", "0")   # tests never use the real network

    # Only the rate-limit tests choose which headers identify a visitor.
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("CLIENT_IP_HEADER", raising=False)
    monkeypatch.delenv("SHOW_CLIENT_INFO", raising=False)

    yield
