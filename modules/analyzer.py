"""
Heuristic URL analyzer for PhishGuard.

Returns a dict with the keys used by templates/result.html:
url, hostname, scheme, port, path, ip_type, score, risk_level,
indicators, notes   (or just {"error": "..."} on failure).
"""

import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

# Use the bundled public-suffix snapshot: no network access, no disk cache.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

try:
    _extract("example.com")  # load the suffix list now, not on the first request
except Exception:
    pass

MAX_URL_LENGTH = 2048
LONG_URL_THRESHOLD = 75
MAX_SUBDOMAIN_LABELS = 2
STANDARD_PORTS = {80, 443}
RECENT_CERT_DAYS = 7

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "verification", "update", "secure", "account",
    "banking", "password", "signin", "confirm", "wallet",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "shorturl.at", "cutt.ly",
}

SUSPICIOUS_TLDS = {
    "top", "click", "work", "zip", "mov", "gq", "tk", "xyz",
}

SCHEME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
FORBIDDEN_CHARS = re.compile(r"[\x00-\x20\x7f]")  # control chars and spaces


def registered_domain_of(hostname):
    """example.com for www.example.com, example.co.uk for a.b.example.co.uk, else None."""
    extracted = _extract(str(hostname or "").strip().rstrip(".").lower())

    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"

    return None


def _classify_ip(ip):
    if ip.is_loopback:
        return "Loopback IP"
    if ip.is_link_local:
        return "Link-local IP"
    if ip.is_private:
        return "Private IP"
    if ip.is_global:
        return "Public (Global) IP"
    return "Reserved IP"


def _risk_level(score):
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


# ---------------------------------------------------------------------------
# Brand impersonation (typosquatting / look-alike / combosquatting)
# brand label -> official registered domains that must never be flagged
# ---------------------------------------------------------------------------
BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "google": {
        "google.com", "googleapis.com", "googleusercontent.com",
        "googlesyndication.com", "googletagmanager.com", "google-analytics.com",
        "googleadservices.com", "googlevideo.com", "gstatic.com",
    },
    "microsoft": {"microsoft.com", "microsoftonline.com", "microsoft365.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amazon-adsystem.com", "amazonpay.com"},
    "facebook": {"facebook.com", "facebookmail.com"},
    "instagram": {"instagram.com", "cdninstagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "twitter": {"twitter.com"},
    "github": {"github.com", "githubusercontent.com", "github.io", "githubassets.com"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com"},
    "outlook": {"outlook.com"},
    "office365": {"office365.com"},
    "icloud": {"icloud.com"},
    "yahoo": {"yahoo.com"},
    "ebay": {"ebay.com"},
    "alibaba": {"alibaba.com", "alibabacloud.com"},
    "aliexpress": {"aliexpress.com"},
    "walmart": {"walmart.com"},
    "wellsfargo": {"wellsfargo.com"},
    "chase": {"chase.com"},
    "citibank": {"citibank.com"},
    "hsbc": {"hsbc.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "spotify": {"spotify.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "bkash": {"bkash.com"},
    "nagad": {"nagad.com.bd"},
    "daraz": {"daraz.com.bd", "daraz.pk"},
    "telegram": {"telegram.org"},
    "tiktok": {"tiktok.com"},
    "adobe": {"adobe.com"},
    "docusign": {"docusign.com", "docusign.net"},
}

OFFICIAL_DOMAINS = set().union(*BRAND_DOMAINS.values())

# Real words/companies that are one edit away from a brand name
TYPO_EXCEPTIONS = {"finance", "paypay"}

# Words that, glued to a brand name (paypalsecure, securepaypal), look deceptive
CONCAT_WORDS = SUSPICIOUS_KEYWORDS | {
    "support", "help", "service", "services", "billing",
    "alert", "alerts", "security", "online", "official",
}

_LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t"})


def _homoglyph_variants(text):
    """Undo common look-alike tricks: paypa1 -> paypal, arnazon -> amazon."""
    base = text.translate(_LEET).replace("rn", "m").replace("vv", "w")
    return {base.replace("1", "l"), base.replace("1", "i")}


def _edit_distance(a, b, limit):
    """Damerau-Levenshtein (optimal string alignment) distance."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1

    prev2 = None
    prev = list(range(len(b) + 1))

    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)

        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)

            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)

        prev2, prev = prev, cur

    return prev[-1]


def _find_brand_impersonation(extracted):
    """
    Return (points, brand, message) for the strongest brand-impersonation
    pattern found in the domain, or None.
    """
    label = extracted.domain

    if not label:
        return None

    registered = f"{label}.{extracted.suffix}" if extracted.suffix else label

    if registered in OFFICIAL_DOMAINS:
        return None

    parts = [p for p in label.split("-") if p]
    joined = "".join(parts)
    sub_tokens = [
        t for s in extracted.subdomain.split(".") for t in s.split("-") if t
    ]

    best = None

    def consider(points, brand, message):
        nonlocal best
        if best is None or points > best[0]:
            best = (points, brand, message)

    for brand in BRAND_DOMAINS:

        # The brand's own name (google.com, google.com.bd, mail.google.com)
        if label == brand:
            continue

        # 1. Look-alike characters: paypa1, g00gle, arnazon
        for part in parts:
            if part != brand and brand in _homoglyph_variants(part):
                consider(
                    30, brand,
                    f"Domain imitates the brand '{brand}' using look-alike characters."
                )

        # 2. Misspelling / hyphen split (long brand names only: fewer false hits)
        if len(brand) >= 6:
            if joined == brand and len(parts) > 1:
                consider(
                    25, brand,
                    f"Domain splits the brand name '{brand}' with a hyphen."
                )

            limit = 1 if len(brand) <= 8 else 2

            for part in parts:
                if part in TYPO_EXCEPTIONS or part == brand:
                    continue

                if 0 < _edit_distance(part, brand, limit) <= limit:
                    consider(
                        25, brand,
                        f"Domain looks like a misspelling of '{brand}' "
                        "(possible typosquatting)."
                    )

        # 3. Brand name used on an unrelated domain
        if brand in parts:
            consider(
                20, brand,
                f"Domain contains the brand name '{brand}' but is not an "
                f"official {brand} domain."
            )
        elif brand in sub_tokens:
            consider(
                20, brand,
                f"Subdomain uses the brand name '{brand}' on an unrelated domain."
            )
        elif len(brand) >= 5:
            for part in parts:
                if any(part in (brand + w, w + brand) for w in CONCAT_WORDS):
                    consider(
                        20, brand,
                        f"Domain combines the brand name '{brand}' with a "
                        "deceptive word."
                    )

    return best


def analyze_url(url):

    # ---------- Input validation ----------
    if not isinstance(url, str) or not url.strip():
        return {"error": "Please enter a URL."}

    url = url.strip()

    if len(url) > MAX_URL_LENGTH:
        return {"error": f"URL is too long (maximum {MAX_URL_LENGTH} characters)."}

    if FORBIDDEN_CHARS.search(url):
        return {"error": "URL contains spaces or control characters."}

    notes = []
    indicators = []
    score = 0
    brand_match = None
    registered_domain = None

    # ---------- Normalization ----------
    if not SCHEME_PATTERN.match(url):
        url = "https://" + url
        notes.append("No scheme was provided, so HTTPS was assumed.")

    try:
        parts = urlsplit(url)
        port = parts.port
        hostname = parts.hostname
    except ValueError:
        return {"error": "The URL could not be parsed."}

    scheme = parts.scheme.lower()

    if scheme not in ("http", "https"):
        return {"error": "Only http and https URLs are supported."}

    if not hostname:
        return {"error": "The URL does not contain a hostname."}

    hostname = hostname.rstrip(".")

    # ---------- Hostname type ----------
    ip = None
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        pass

    if ip is None:
        # A real TLD is never numeric. This rejects obfuscated IP forms such as
        # 2130706433, 127.1, 999.1.1.1 or 0x7f.0.0.1.
        last_label = hostname.rsplit(".", 1)[-1]
        if last_label.isdigit() or last_label.startswith("0x"):
            return {"error": "Invalid IP address or hostname."}

        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            return {"error": "The hostname is not valid."}

        if len(hostname) > 253:
            return {"error": "The hostname is too long."}

        ip_type = "Domain Name"
    else:
        ip_type = _classify_ip(ip)

    # ---------- Heuristics ----------

    # 1. URL length
    if len(url) > LONG_URL_THRESHOLD:
        score += 10
        indicators.append(
            f"URL is long ({len(url)} characters; threshold {LONG_URL_THRESHOLD})."
        )

    # 2. Non-HTTPS
    if scheme != "https":
        score += 10
        indicators.append("URL does not use HTTPS.")

    # 3. IP address host
    if ip is not None:
        if ip_type == "Public (Global) IP":
            score += 25
            indicators.append("Hostname is a public IP address instead of a domain name.")
        else:
            notes.append(
                f"Hostname is a {ip_type}. This is informational and not "
                "treated as malicious by itself."
            )

    # 4. Suspicious keywords (whole tokens, not substrings)
    text = f"{hostname} {parts.path} {parts.query}".lower()
    tokens = set(re.split(r"[^a-z0-9]+", text))
    found_keywords = sorted(SUSPICIOUS_KEYWORDS & tokens)

    if found_keywords:
        score += min(len(found_keywords) * 5, 20)
        indicators.append(
            "Suspicious keywords found: " + ", ".join(found_keywords) + "."
        )

    # 5. '@' in the authority part (user-info trick)
    if "@" in parts.netloc:
        score += 15
        indicators.append(
            "URL contains '@' before the hostname; everything before it is "
            "ignored by browsers and may be used to disguise the real host."
        )

    if ip is None:
        labels = hostname.split(".")

        # 6. Excessive subdomains (via public-suffix aware parsing)
        extracted = _extract(hostname)
        subdomain_labels = [l for l in extracted.subdomain.split(".") if l]

        if len(subdomain_labels) > MAX_SUBDOMAIN_LABELS:
            score += 10
            indicators.append(
                f"Excessive subdomains ({len(subdomain_labels)} subdomain levels)."
            )

        # 7. Hyphen in hostname (ignore punycode labels)
        if any("-" in l and not l.startswith("xn--") for l in labels):
            score += 5
            indicators.append("Hostname contains a hyphen.")

        # 8. Known URL shortener (exact domain match)
        for shortener in URL_SHORTENERS:
            if hostname == shortener or hostname.endswith("." + shortener):
                score += 20
                indicators.append(f"Known URL shortener: {shortener}.")
                break

        # 9. Punycode / IDN
        if any(l.startswith("xn--") for l in labels):
            score += 15
            indicators.append(
                "Hostname uses Punycode/IDN, which can be used for "
                "look-alike (homograph) domains."
            )

        # 10. Suspicious TLD
        tld = extracted.suffix.rsplit(".", 1)[-1] if extracted.suffix else ""
        if tld in SUSPICIOUS_TLDS:
            score += 5
            indicators.append(f"Suspicious top-level domain: .{tld}")

        if extracted.domain and extracted.suffix:
            registered_domain = f"{extracted.domain}.{extracted.suffix}"

        # 10b. Brand impersonation (typosquatting / look-alike / combosquatting)
        impersonation = _find_brand_impersonation(extracted)

        if impersonation:
            points, brand_match, message = impersonation
            score += points
            indicators.append(message)

    # 11. Non-standard port
    if port is not None and port not in STANDARD_PORTS:
        score += 5
        indicators.append(f"Non-standard port: {port}.")

    score = min(score, 100)

    return {
        "url": url,
        "hostname": hostname,
        "scheme": scheme,
        "port": port,
        "path": parts.path,
        "ip_type": ip_type,
        "score": score,
        "risk_level": _risk_level(score),
        "indicators": indicators,
        "notes": notes,
        "keywords": found_keywords,
        "brand_match": brand_match,
        "registered_domain": registered_domain,
    }


def apply_certificate_signals(result, ssl_result):
    """
    Adjust the risk score using TLS certificate age.

    A recently issued certificate is only a weak signal on its own (legitimate
    sites renew certificates regularly), so it adds +5. Combined with
    suspicious keywords in the URL it adds +10 more.

    Only a certificate that passed verification is used. Updates and returns
    the result dict.
    """
    if not result or result.get("error") or not ssl_result:
        return result

    if not ssl_result.get("valid"):
        return result

    age = ssl_result.get("certificate_age_days")

    if age is None or age < 0 or age > RECENT_CERT_DAYS:
        return result

    added = 5
    result["indicators"].append(
        f"TLS certificate was issued very recently ({age} day(s) ago)."
    )

    if result.get("keywords"):
        added += 10
        result["indicators"].append(
            "A recently issued certificate combined with suspicious keywords "
            "in the URL is a common phishing pattern."
        )

    result["notes"].append(
        "Certificate age is a weak signal on its own: legitimate sites also "
        "renew certificates regularly."
    )

    result["score"] = min(result["score"] + added, 100)
    result["risk_level"] = _risk_level(result["score"])

    return result


def apply_virustotal_signals(result, vt_result):
    """
    Adjust the risk score using VirusTotal detections.

    5+ malicious detections -> +60, 1-4 -> +30, suspicious only -> +10.
    A clean or missing report never lowers the score (absence of detections
    is not proof of safety).
    """
    if not result or result.get("error") or not vt_result:
        return result

    if (
        not vt_result.get("enabled")
        or vt_result.get("error")
        or not vt_result.get("found")
    ):
        return result

    malicious = int(vt_result.get("malicious", 0))
    suspicious = int(vt_result.get("suspicious", 0))

    if malicious >= 5:
        points = 60
        message = (
            f"VirusTotal: {malicious} security vendors flagged this URL "
            "as malicious."
        )
    elif malicious >= 1:
        points = 30
        message = (
            f"VirusTotal: {malicious} security vendor(s) flagged this URL "
            "as malicious."
        )
    elif suspicious >= 1:
        points = 10
        message = (
            f"VirusTotal: {suspicious} security vendor(s) flagged this URL "
            "as suspicious."
        )
    else:
        return result

    result["indicators"].append(message)
    result["score"] = min(result["score"] + points, 100)
    result["risk_level"] = _risk_level(result["score"])

    return result


def apply_domain_age_signals(result, rdap):
    """
    Adjust the score using how recently the domain was registered.

    7 days or less -> +25, up to 30 days -> +15, up to 90 days -> +5.
    An old domain never lowers the score: criminals also buy old domains.
    """
    if not result or result.get("error") or not rdap:
        return result

    if (
        not rdap.get("found")
        or rdap.get("error")
        or rdap.get("age_days") is None
    ):
        return result

    age = int(rdap["age_days"])

    if age <= 7:
        points = 25
        message = f"The domain was registered only {age} day(s) ago."
    elif age <= 30:
        points = 15
        message = f"The domain was registered {age} days ago (less than a month)."
    elif age <= 90:
        points = 5
        message = f"The domain was registered {age} days ago (less than three months)."
    else:
        return result

    result["indicators"].append(message)
    result["score"] = min(result["score"] + points, 100)
    result["risk_level"] = _risk_level(result["score"])

    return result
