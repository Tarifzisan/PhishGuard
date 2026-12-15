"""
Domain age through RDAP, the modern replacement for WHOIS.

Why: a brand-new domain is one of the strongest phishing signals.

Privacy: only the REGISTERED DOMAIN NAME (for example example.com, never the
full link) is sent, and only to that domain's own registry, which is found in
IANA's official bootstrap list. Turn it off with RDAP_ENABLED=0.

Safety: https only, every host must resolve to public addresses, redirects are
followed by hand (at most 3) and re-checked, responses are size limited, and
nothing from a failure is ever shown to the visitor.
"""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import requests

from modules.cache import TTLCache
# Same public-address guard the certificate checker uses.
from modules.ssl_checker import BlockedTargetError, _resolve_public_addresses

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
REQUEST_TIMEOUT = 5            # seconds per request
MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 1_000_000

BOOTSTRAP_TTL = 24 * 3600      # which registry serves which ending
FOUND_TTL = 24 * 3600          # a registration date does not change
MISSING_TTL = 10 * 60          # "no record" may change soon

HEADERS = {
    "Accept": "application/rdap+json, application/json",
    "User-Agent": "PhishGuard/1.0 (educational URL analyzer)",
}

_DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}")

_cache = TTLCache(ttl=FOUND_TTL)
_short_cache = TTLCache(ttl=MISSING_TTL)
_bootstrap_cache = TTLCache(ttl=BOOTSTRAP_TTL, max_entries=2)

GENERIC_ERROR = "Domain age lookup is unavailable right now."


def rdap_enabled():
    return os.getenv("RDAP_ENABLED", "1").strip() != "0"


def age_label(days):
    if days <= 0:
        return "today"
    if days == 1:
        return "1 day ago"
    if days < 60:
        return f"{days} days ago"
    if days < 730:
        return f"{days // 30} months ago"
    return f"{days // 365} years ago"


def _fetch(url):
    """GET with manual, validated redirects. Returns the final response."""
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)

        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("only https addresses are allowed")

        _resolve_public_addresses(parts.hostname)  # raises BlockedTargetError

        response = requests.get(
            url,
            headers=HEADERS,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True,
        )

        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location", "")
            response.close()

            if not location:
                raise ValueError("redirect without a location")

            url = urljoin(url, location)
            continue

        return response

    raise ValueError("too many redirects")


def _read_json(response):
    body = b""

    for chunk in response.iter_content(65536):
        body += chunk

        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("response too large")

    return json.loads(body)


def _bootstrap():
    """Map of domain ending -> RDAP server, from IANA (cached for a day)."""
    cached = _bootstrap_cache.get("dns")

    if cached is not None:
        return cached

    response = _fetch(BOOTSTRAP_URL)

    if response.status_code != 200:
        raise ValueError("bootstrap list unavailable")

    mapping = {}

    for entry in _read_json(response).get("services", []):
        tlds, urls = entry[0], entry[1]
        secure = [u for u in urls if str(u).startswith("https://")]

        if secure:
            for tld in tlds:
                mapping[str(tld).lower()] = secure[0]

    if not mapping:
        raise ValueError("empty bootstrap list")

    _bootstrap_cache.set("dns", mapping)
    return mapping


def _parse_date(value):
    if not value:
        return None

    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None

    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _registrar(data):
    try:
        for entity in data.get("entities") or []:
            if "registrar" in (entity.get("roles") or []):
                for item in (entity.get("vcardArray") or [None, []])[1]:
                    if item and item[0] == "fn" and len(item) >= 4:
                        return str(item[3])[:120]
    except (TypeError, IndexError, AttributeError):
        pass

    return None


def lookup_domain_age(domain):
    """
    Look up when a registered domain was created.
    Never raises. "found" is True only when a registration date was published.
    """
    result = {
        "enabled": rdap_enabled(),
        "supported": True,
        "found": False,
        "domain": domain,
        "created": None,
        "expires": None,
        "age_days": None,
        "age_label": None,
        "registrar": None,
        "error": None,
    }

    if not result["enabled"]:
        return result

    domain = str(domain or "").strip().lower()

    if not _DOMAIN.fullmatch(domain):
        result["error"] = GENERIC_ERROR
        return result

    for cache in (_cache, _short_cache):
        cached = cache.get(domain)

        if cached is not None:
            return cached

    try:
        base = _bootstrap().get(domain.rsplit(".", 1)[-1])

        if not base:
            result["supported"] = False
            _cache.set(domain, result)
            return result

        response = _fetch(base.rstrip("/") + "/domain/" + domain)

        if response.status_code == 404:
            _short_cache.set(domain, result)
            return result

        if response.status_code != 200:
            result["error"] = GENERIC_ERROR
            return result

        data = _read_json(response)

    except (requests.RequestException, ValueError, BlockedTargetError, OSError):
        result["error"] = GENERIC_ERROR
        return result

    events = {
        event.get("eventAction"): event.get("eventDate")
        for event in (data.get("events") or [])
        if isinstance(event, dict)
    }

    created = _parse_date(events.get("registration"))
    expires = _parse_date(events.get("expiration"))

    if created is None:
        _short_cache.set(domain, result)   # answered, but published no creation date
        return result

    age_days = max(0, (datetime.now(timezone.utc) - created).days)

    result.update(
        found=True,
        created=created.strftime("%Y-%m-%d"),
        expires=expires.strftime("%Y-%m-%d") if expires else None,
        age_days=age_days,
        age_label=age_label(age_days),
        registrar=_registrar(data),
    )

    _cache.set(domain, result)
    return result
