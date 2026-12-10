"""
SSL/TLS certificate checker for PhishGuard.

Security notes:
- Certificate verification is always ON (certifi CA bundle).
- SSRF guard: the hostname is resolved first and the scan is refused if ANY
  resolved address is not a public (global) IP.
- DNS-rebinding protection: we connect to the already-validated IP address
  (not the hostname again), while still sending SNI and verifying the
  certificate against the original hostname.
- Minimum TLS version is 1.2.
"""

import ipaddress
import socket
import ssl
from datetime import datetime, timezone

import certifi

from modules.cache import TTLCache

TLS_PORT = 443
CACHE_TTL = 300  # seconds
CONNECT_TIMEOUT = 5  # seconds (applies to connect and handshake)
MAX_HOSTNAME_LENGTH = 253

# OpenSSL X509 verify codes (SSLCertVerificationError.verify_code)
VERIFY_NOT_YET_VALID = 9
VERIFY_EXPIRED = 10
VERIFY_SELF_SIGNED = 18
VERIFY_SELF_SIGNED_IN_CHAIN = 19
VERIFY_UNKNOWN_ISSUER = 20
VERIFY_UNVERIFIABLE_LEAF = 21
VERIFY_HOSTNAME_MISMATCH = 62

UNTRUSTED_CODES = {
    VERIFY_SELF_SIGNED,
    VERIFY_SELF_SIGNED_IN_CHAIN,
    VERIFY_UNKNOWN_ISSUER,
    VERIFY_UNVERIFIABLE_LEAF,
}


class BlockedTargetError(Exception):
    """Raised when the target resolves to a non-public address."""


def _normalize_hostname(domain):
    """Validate and normalize a hostname (IDNA -> ASCII, lowercase)."""
    if not isinstance(domain, str):
        raise ValueError("Hostname must be a string.")

    host = domain.strip().rstrip(".").lower()

    if not host or len(host) > MAX_HOSTNAME_LENGTH:
        raise ValueError("Invalid hostname length.")

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Hostname is not a valid IDNA name.")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host  # Not an IP literal -> good

    raise ValueError("IP addresses are not supported for SSL analysis.")


def _resolve_public_addresses(host):
    """
    Resolve host and return a list of public IP strings.
    Raises BlockedTargetError if ANY address is not globally routable.
    """
    infos = socket.getaddrinfo(host, TLS_PORT, type=socket.SOCK_STREAM)

    addresses = []

    for _family, _type, _proto, _canon, sockaddr in infos:
        raw = sockaddr[0].split("%")[0]  # strip IPv6 scope id
        ip = ipaddress.ip_address(raw)

        # Unwrap IPv4-mapped IPv6 (::ffff:127.0.0.1)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped

        if not ip.is_global:
            raise BlockedTargetError(
                "Target resolves to a non-public address; scan blocked."
            )

        if raw not in addresses:
            addresses.append(raw)

    if not addresses:
        raise socket.gaierror("No addresses returned.")

    return addresses


def _open_connection(addresses):
    """Try each validated address until one connects."""
    last_error = None

    for address in addresses:
        try:
            return socket.create_connection(
                (address, TLS_PORT),
                timeout=CONNECT_TIMEOUT
            ), address
        except OSError as error:
            last_error = error

    raise last_error


def _extract_common_names(name_groups):
    """Extract commonName values from issuer/subject structures."""
    names = []

    for group in name_groups or []:
        for key, value in group:
            if key == "commonName":
                names.append(value)

    return ", ".join(names) or "Unknown"


def _parse_cert_time(value):
    """Parse certificate time string into an aware UTC datetime."""
    timestamp = ssl.cert_time_to_seconds(value)
    return datetime.fromtimestamp(timestamp, timezone.utc)


def _check_uncached(domain):

    result = {
        "domain": domain,
        "valid": False,
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "valid_until": None,
        "days_remaining": None,
        "certificate_age_days": None,
        "hostname_match": False,
        "expiry_status": "Unknown",
        "tls_version": None,
        "san_domains": [],
        "chain_length": None,
        "chain_available": False,
        "resolved_ip": None,
        "blocked": False,
        "errors": []
    }

    # ---- Input validation ----
    try:
        host = _normalize_hostname(domain)
    except ValueError as error:
        result["errors"].append(str(error))
        return result

    try:
        # ---- SSRF guard ----
        addresses = _resolve_public_addresses(host)

        context = ssl.create_default_context(cafile=certifi.where())
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        # check_hostname and CERT_REQUIRED are already the defaults.

        connection, connected_ip = _open_connection(addresses)
        result["resolved_ip"] = connected_ip

        with connection:

            # Connect to the validated IP, but verify against the hostname
            with context.wrap_socket(
                connection,
                server_hostname=host
            ) as ssl_socket:

                certificate = ssl_socket.getpeercert()

                result["issuer"] = _extract_common_names(
                    certificate.get("issuer")
                )
                result["subject"] = _extract_common_names(
                    certificate.get("subject")
                )

                valid_from = certificate.get("notBefore")
                valid_until = certificate.get("notAfter")

                result["valid_from"] = valid_from
                result["valid_until"] = valid_until

                now = datetime.now(timezone.utc)

                if valid_from:
                    issued = _parse_cert_time(valid_from)
                    result["certificate_age_days"] = (now - issued).days

                if valid_until:
                    expiry = _parse_cert_time(valid_until)
                    remaining_days = (expiry - now).days

                    result["days_remaining"] = remaining_days

                    if remaining_days < 0:
                        result["expiry_status"] = "Expired"
                    elif remaining_days <= 30:
                        result["expiry_status"] = "Expiring Soon"
                    else:
                        result["expiry_status"] = "Valid"

                # The handshake succeeded with check_hostname=True,
                # so the hostname matched the certificate.
                result["hostname_match"] = True

                result["tls_version"] = ssl_socket.version()

                result["san_domains"] = [
                    value
                    for name_type, value in certificate.get(
                        "subjectAltName", []
                    )
                    if name_type == "DNS"
                ]

                # Chain info (available in newer Python versions only)
                if hasattr(ssl_socket, "get_verified_chain"):
                    try:
                        chain = ssl_socket.get_verified_chain()
                        result["chain_length"] = len(chain)
                        result["chain_available"] = True
                    except (ssl.SSLError, OSError) as error:
                        result["errors"].append(
                            f"Certificate chain retrieval failed: {error}"
                        )

                result["valid"] = True

    except BlockedTargetError as error:
        result["blocked"] = True
        result["errors"].append(str(error))

    except ssl.SSLCertVerificationError as error:
        # NOTE: must come before ssl.SSLError (it is a subclass)
        code = getattr(error, "verify_code", None)

        if code == VERIFY_EXPIRED:
            result["expiry_status"] = "Expired"
            result["errors"].append("Certificate has expired.")
        elif code == VERIFY_NOT_YET_VALID:
            result["errors"].append("Certificate is not yet valid.")
        elif code == VERIFY_HOSTNAME_MISMATCH:
            result["hostname_match"] = False
            result["errors"].append(
                "Certificate does not match the hostname."
            )
        elif code in UNTRUSTED_CODES:
            result["errors"].append(
                "Certificate is self-signed or issued by an untrusted CA."
            )
        else:
            result["errors"].append(
                f"Certificate verification failed: {error}"
            )

    except ssl.SSLError as error:
        result["errors"].append(f"SSL error: {error}")

    except socket.timeout:
        result["errors"].append("Connection timed out.")

    except socket.gaierror:
        result["errors"].append("DNS resolution failed.")

    except ConnectionRefusedError:
        result["errors"].append("Connection refused on port 443.")

    except OSError as error:
        result["errors"].append(f"Network error: {error}")

    except Exception as error:
        result["errors"].append(f"SSL analysis failed: {error}")

    return result


_cache = TTLCache(ttl=CACHE_TTL)


def check_ssl_certificate(domain):
    """
    Certificate check with a 5-minute cache. Only deterministic outcomes are
    cached (verified certificates and blocked targets); timeouts and other
    errors are always retried.
    """
    key = str(domain).strip().rstrip(".").lower()

    cached = _cache.get(key)

    if cached is not None:
        return cached

    result = _check_uncached(domain)

    if result.get("valid") or result.get("blocked"):
        _cache.set(key, result)

    return result


if __name__ == "__main__":
    import json

    for target in ["example.com", "localhost", "127.0.0.1", "expired.badssl.com"]:
        print(target)
        print(json.dumps(check_ssl_certificate(target), indent=2))
        print("-" * 40)
