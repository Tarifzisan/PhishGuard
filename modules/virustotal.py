"""
VirusTotal URL reputation lookup for PhishGuard (API v3, read-only).

- Reads the API key from the VIRUSTOTAL_API_KEY environment variable (.env).
  Without a key the feature is simply disabled.
- Only LOOKS UP a URL; it never submits a URL for scanning.
- Client-side rate limit (default 4 requests/minute = VirusTotal free tier)
  and an in-memory cache, so repeated scans do not burn the quota.
- Errors never raise: they are returned in result["error"].
"""

import base64
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urldefrag

import requests

API_BASE = "https://www.virustotal.com/api/v3"
REQUEST_TIMEOUT = 8            # seconds
FOUND_CACHE_TTL = 3600         # seconds
NOT_FOUND_CACHE_TTL = 600      # seconds
DEFAULT_RATE_LIMIT = 4         # requests per minute
MAX_CACHE_ENTRIES = 500

NON_PUBLIC_IP_TYPES = {
    "Private IP", "Loopback IP", "Link-local IP", "Reserved IP",
}

_SHA256 = re.compile(r"[0-9a-f]{64}")

_cache = {}
_request_times = deque()
_lock = threading.Lock()


def url_id(url):
    """VirusTotal URL identifier: URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def should_check_virustotal(result):
    """Never send private/loopback addresses to a third-party service."""
    if not result or result.get("error") or not result.get("url"):
        return False

    return result.get("ip_type") not in NON_PUBLIC_IP_TYPES


def _rate_limit():
    try:
        return max(1, int(os.getenv("VIRUSTOTAL_RATE_LIMIT_PER_MIN", DEFAULT_RATE_LIMIT)))
    except ValueError:
        return DEFAULT_RATE_LIMIT


def _acquire_slot():
    now = time.monotonic()
    limit = _rate_limit()

    with _lock:
        while _request_times and now - _request_times[0] >= 60:
            _request_times.popleft()

        if len(_request_times) >= limit:
            return False

        _request_times.append(now)
        return True


def _store(identifier, result, ttl):
    with _lock:
        if len(_cache) >= MAX_CACHE_ENTRIES:
            _cache.clear()

        _cache[identifier] = (time.monotonic() + ttl, dict(result))


def lookup_url(url):

    result = {
        "enabled": False,
        "found": False,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "last_analysis_date": None,
        "permalink": None,
        "cached": False,
        "error": None,
    }

    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    if not api_key:
        return result

    result["enabled"] = True

    # The fragment (#...) can carry tokens and is not needed for reputation.
    identifier = url_id(urldefrag(url)[0])

    with _lock:
        cached = _cache.get(identifier)

        if cached and cached[0] > time.monotonic():
            data = dict(cached[1])
            data["cached"] = True
            return data

    if not _acquire_slot():
        result["error"] = (
            "VirusTotal rate limit reached. Please try again in a minute."
        )
        return result

    try:
        response = requests.get(
            f"{API_BASE}/urls/{identifier}",
            headers={"x-apikey": api_key, "accept": "application/json"},
            timeout=REQUEST_TIMEOUT,
        )

    except requests.Timeout:
        result["error"] = "VirusTotal request timed out."
        return result

    except requests.RequestException:
        result["error"] = "Could not reach VirusTotal."
        return result

    status = response.status_code

    if status == 404:
        _store(identifier, result, NOT_FOUND_CACHE_TTL)
        return result

    if status in (401, 403):
        result["error"] = "VirusTotal rejected the API key."
        return result

    if status == 429:
        result["error"] = "VirusTotal quota exceeded. Try again later."
        return result

    if status != 200:
        result["error"] = f"VirusTotal returned HTTP {status}."
        return result

    try:
        data = response.json()["data"]
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        result["malicious"] = int(stats.get("malicious", 0))
        result["suspicious"] = int(stats.get("suspicious", 0))
        result["harmless"] = int(stats.get("harmless", 0))
        result["undetected"] = int(stats.get("undetected", 0))

        timestamp = attributes.get("last_analysis_date")

        if timestamp:
            result["last_analysis_date"] = datetime.fromtimestamp(
                int(timestamp), timezone.utc
            ).strftime("%Y-%m-%d %H:%M UTC")

        report_id = str(data.get("id", ""))

        if _SHA256.fullmatch(report_id):
            result["permalink"] = (
                f"https://www.virustotal.com/gui/url/{report_id}"
            )

    except (ValueError, KeyError, TypeError, AttributeError):
        result["error"] = "VirusTotal returned an unexpected response."
        result["malicious"] = result["suspicious"] = 0
        return result

    result["found"] = True
    _store(identifier, result, FOUND_CACHE_TTL)

    return result
