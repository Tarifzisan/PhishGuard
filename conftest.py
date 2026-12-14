# Its presence makes pytest add the project root to sys.path, so
# `from modules.analyzer import ...` works in tests/.

import pytest


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """No cached lookups or rate-limit counters may leak from one test into another."""
    from modules import dns_lookup, ratelimit, ssl_checker

    dns_lookup._cache.clear()
    ssl_checker._cache.clear()
    ratelimit.limiter.reset()

    # Tests send many scans from one address; rate-limit tests turn this back on.
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "0")

    yield
