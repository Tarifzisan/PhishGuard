"""
DNS intelligence for PhishGuard (A, AAAA, MX, NS, TXT).

The five record types are queried AT THE SAME TIME, so a lookup takes as long
as the slowest query instead of the sum of all five. Clean results are cached
for 5 minutes; results with errors are never cached.
"""

from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver

from modules.analyzer import registered_domain_of
from modules.cache import TTLCache

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]

RESOLVER_TIMEOUT = 3   # seconds per attempt
RESOLVER_LIFETIME = 5  # seconds in total per query
MAX_RECORDS_PER_TYPE = 20
MAX_VALUE_LENGTH = 500
CACHE_TTL = 300        # seconds

# Mail, name-server and text (SPF) records live on the registered domain, not
# on a subdomain such as www, so these are read from the parent.
PARENT_TYPES = {"MX", "NS", "TXT"}

NXDOMAIN_MESSAGE = "Domain does not exist (NXDOMAIN)."

_cache = TTLCache(ttl=CACHE_TTL)

# A separate pool (not the app's) so nested waiting can never deadlock.
_pool = ThreadPoolExecutor(max_workers=10, thread_name_prefix="dns")


def _format_record(record_type, rdata):
    if record_type == "TXT":
        text = b"".join(rdata.strings).decode("utf-8", errors="replace")
    elif record_type == "MX":
        # A Null MX ("0 .") means the domain accepts no email.
        text = f"{rdata.preference} {rdata.exchange.to_text()}"
    else:
        text = rdata.to_text()

    return text[:MAX_VALUE_LENGTH]


def _query(domain, record_type):
    """One DNS query. Returns (values, error_message, is_nxdomain)."""
    try:
        # One resolver per query: resolvers are not guaranteed thread-safe.
        resolver = dns.resolver.Resolver()
        resolver.timeout = RESOLVER_TIMEOUT
        resolver.lifetime = RESOLVER_LIFETIME
    except dns.exception.DNSException as error:
        return [], f"DNS resolver could not be configured: {error}", False

    try:
        answer = resolver.resolve(domain, record_type)

        values = [
            _format_record(record_type, rdata)
            for rdata in list(answer)[:MAX_RECORDS_PER_TYPE]
        ]

        return values, None, False

    except dns.resolver.NoAnswer:
        # The domain exists but has no record of this type: normal.
        return [], None, False

    except dns.resolver.NXDOMAIN:
        return [], NXDOMAIN_MESSAGE, True

    except dns.resolver.NoNameservers:
        return [], f"{record_type}: no nameserver could answer the query.", False

    except dns.exception.Timeout:
        return [], f"{record_type}: DNS query timed out.", False

    except Exception as error:
        return [], f"{record_type}: lookup failed ({type(error).__name__}).", False


def lookup_dns(domain):

    name = str(domain).strip().rstrip(".").lower()

    parent = registered_domain_of(name)

    if parent == name:
        parent = None  # already the registered domain

    key = f"{name}|{parent or ''}"

    cached = _cache.get(key)

    if cached is not None:
        return cached

    result = {
        "domain": domain,
        "parent_domain": parent,
        "records": {record_type: [] for record_type in RECORD_TYPES},
        "errors": [],
    }

    futures = [
        (
            record_type,
            _pool.submit(
                _query,
                parent if parent and record_type in PARENT_TYPES else domain,
                record_type,
            ),
        )
        for record_type in RECORD_TYPES
    ]

    errors = []
    nxdomain = False

    for record_type, future in futures:
        values, error, is_nxdomain = future.result()

        result["records"][record_type] = values
        nxdomain = nxdomain or is_nxdomain

        if error:
            errors.append(error)

    if nxdomain:
        # One clear message instead of the same error five times.
        result["errors"] = [NXDOMAIN_MESSAGE]
    else:
        result["errors"] = list(dict.fromkeys(errors))  # de-duplicate, keep order

    if not result["errors"]:
        _cache.set(key, result)

    return result
