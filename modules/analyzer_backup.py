
import re
import ipaddress
from urllib.parse import urlparse


# Suspicious keywords commonly found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "banking",
    "password",
    "signin",
    "confirm",
    "wallet"
]


# Common URL shortening services
SHORTENED_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "shorturl.at",
    "cutt.ly"
]


def analyze_url(url):
    """
    Analyze a URL using rule-based phishing indicators.

    Returns:
        dict: URL analysis results, risk score,
              risk level, and detected indicators.
    """

    score = 0
    indicators = []

    # Validate empty input
    if not isinstance(url, str) or not url.strip():
        return {
            "error": "Please enter a valid URL."
        }

    url = url.strip()

    # Add HTTPS if the URL has no scheme
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    # Parse URL
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            return {
                "error": "Invalid URL. Hostname not found."
            }

        if parsed.scheme.lower() not in ("http", "https"):
            return {
                "error": "Only HTTP and HTTPS URLs are supported."
            }

    except ValueError:
        return {
            "error": "Invalid URL format."
        }

    hostname = hostname.lower()

    # 1. Check URL length
    if len(url) > 75:
        score += 10
        indicators.append("Unusually long URL")

    # 2. Check HTTPS
    if parsed.scheme.lower() != "https":
        score += 10
        indicators.append("URL does not use HTTPS")

    # 3. Check whether hostname is an IP address
    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True

        score += 25
        indicators.append(
            "URL uses an IP address instead of a domain"
        )

    except ValueError:
        pass

    # 4. Check suspicious keywords
    found_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url.lower()
    ]

    if found_keywords:
        keyword_score = min(len(found_keywords) * 5, 20)
        score += keyword_score

        indicators.append(
            "Suspicious keywords found: "
            + ", ".join(found_keywords)
        )

    # 5. Check @ symbol
    if "@" in url:
        score += 15
        indicators.append(
            "URL contains an @ symbol"
        )

    # 6. Check excessive subdomains
    if not is_ip and hostname.count(".") >= 3:
        score += 10
        indicators.append(
            "URL contains multiple subdomains"
        )

    # 7. Check hyphens in hostname
    if "-" in hostname:
        score += 5
        indicators.append(
            "Domain contains a hyphen"
        )

    # 8. Check known URL shortening services
    if hostname in SHORTENED_DOMAINS:
        score += 20
        indicators.append(
            "URL uses a known shortening service"
        )

    # 9. Check punycode domains
    if "xn--" in hostname:
        score += 15
        indicators.append(
            "Domain contains punycode"
        )

    # Keep score between 0 and 100
    score = min(score, 100)

    # Determine risk level
    if score >= 60:
        risk_level = "High Risk"

    elif score >= 30:
        risk_level = "Medium Risk"

    else:
        risk_level = "Low Risk"

    # No suspicious indicators found
    if not indicators:
        indicators.append(
            "No suspicious indicators detected by current checks"
        )

    # Final analysis result
    return {
        "url": url,
        "hostname": hostname,
        "score": score,
        "risk_level": risk_level,
        "indicators": indicators
    }
