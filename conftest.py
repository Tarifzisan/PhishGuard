# Its presence makes pytest add the project root to sys.path, so
# `from modules.analyzer import ...` works in tests/.

import pytest


@pytest.fixture(autouse=True)
def clear_lookup_caches():
    """Cached DNS/SSL results must never leak from one test into another."""
    from modules import dns_lookup, ssl_checker

    dns_lookup._cache.clear()
    ssl_checker._cache.clear()
    yield
