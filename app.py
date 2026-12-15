import ipaddress
import os
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from dotenv import load_dotenv
from werkzeug.exceptions import HTTPException, TooManyRequests
from werkzeug.middleware.proxy_fix import ProxyFix
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)

from modules.analyzer import (
    analyze_url,
    apply_certificate_signals,
    apply_domain_age_signals,
    apply_virustotal_signals,
)
from modules.dns_lookup import lookup_dns
from modules.domain_age import lookup_domain_age, rdap_enabled
from modules.history import (
    clear_history,
    history_enabled,
    last_error,
    recent_scans,
    save_scan,
    visitor_key,
)
from modules.ratelimit import limiter
from modules.report import build_pdf, get_report, report_filename, save_report
from modules.ssl_checker import check_ssl_certificate
from modules.virustotal import lookup_url, should_check_virustotal

load_dotenv()

MAX_URL_LENGTH = 2048

# Each browser gets a random anonymous id so it only ever sees its own history.
VISITOR_COOKIE = "pg_visitor"
VISITOR_MAX_AGE = 60 * 60 * 24 * 365
VISITOR_PATTERN = re.compile(r"[A-Za-z0-9_-]{32,64}")

app = Flask(__name__)


def env_int(name, default, minimum=0):
    try:
        return max(minimum, int(os.getenv(name, default)))
    except (TypeError, ValueError):
        return default


# Behind a proxy (Render) the real visitor address is in X-Forwarded-For.
# TRUSTED_PROXY_HOPS = how many proxies sit in front of the app. Use 0 when
# the app is reached directly: otherwise a client could fake its own address.
_proxy_hops = env_int("TRUSTED_PROXY_HOPS", 1)

if _proxy_hops:
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=_proxy_hops, x_proto=_proxy_hops, x_host=0, x_prefix=0
    )

# Shared pool for the slow network lookups (DNS, SSL, VirusTotal).
_executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="scan")

# Reject oversized request bodies (a URL form needs only a few KB)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self'"
    )
    return response


def is_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def ip_ssl_placeholder(hostname):
    """SSL result shape (all keys) for IP-address targets."""
    return {
        "domain": hostname,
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
        "skipped": True,
        "errors": [],
    }


def ip_headers_to_trust():
    """
    Headers that carry the real visitor address.

    On Render every request comes through Cloudflare, which sets
    CF-Connecting-IP itself (a visitor cannot fake it), while X-Forwarded-For
    is only APPENDED to by Render, so its last entry is a proxy, not the visitor.
    Render sets RENDER=true. Elsewhere nothing is trusted by default, because a
    visitor could add such a header themselves.
    """
    custom = os.getenv("CLIENT_IP_HEADER", "").strip()

    if custom:
        return (custom,)

    if os.getenv("RENDER", "").strip().lower() == "true":
        return ("CF-Connecting-IP", "True-Client-IP")

    return ()


def client_ip():
    """Returns (address, where it came from)."""
    for header in ip_headers_to_trust():
        value = request.headers.get(header, "").split(",")[0].strip()

        try:
            return str(ipaddress.ip_address(value)), header
        except ValueError:
            continue  # missing or not an IP address: try the next source

    return request.remote_addr or "unknown", "proxy chain"


def rate_limit_key(category):
    """Visitors are told apart by address. An IPv6 visitor owns a whole /64."""
    address, _source = client_ip()

    try:
        ip = ipaddress.ip_address(address)

        if ip.version == 6:
            address = str(ipaddress.ip_network(f"{ip}/64", strict=False).network_address)
    except ValueError:
        pass

    return f"{category}:{address}"


def rate_limit_rules(category):
    if category == "scan":
        return [
            (env_int("RATE_LIMIT_SCAN_PER_MIN", 6, 1), 60),
            (env_int("RATE_LIMIT_SCAN_PER_HOUR", 60, 1), 3600),
        ]

    if category == "report":
        return [(20, 60)]

    return [(60, 60)]  # history pages


def enforce_rate_limit(category):
    """Raise 429 when this visitor sent too many requests of one kind."""
    if os.getenv("RATE_LIMIT_ENABLED", "1").strip() == "0":
        return

    allowed, retry_after = limiter.check(
        rate_limit_key(category), rate_limit_rules(category)
    )

    if not allowed:
        app.logger.info("Rate limit hit: %s from %s", category, client_ip()[0])

        raise TooManyRequests(
            description=(
                "You have sent too many requests in a short time. "
                f"Please wait {retry_after} seconds and try again."
            ),
            retry_after=retry_after,
        )


ERROR_COPY = {
    400: ("Bad request", "The request could not be understood."),
    403: ("Request blocked", "This request was not allowed. Go back and try again from the site."),
    404: ("Page not found", "That page does not exist. A report link also stops working about 15 minutes after the check."),
    405: ("Not available here", "This address cannot be opened directly. Use the buttons on the site instead."),
    413: ("Request too large", "The request was too big. Try a shorter link."),
    429: ("Too many requests", "Please wait a moment and try again."),
    500: ("Something went wrong", "An unexpected error happened on our side. Please try again in a moment."),
}


@app.errorhandler(HTTPException)
def handle_http_error(error):
    """Friendly pages instead of Flask's plain defaults. Never shows exception details."""
    code = error.code or 500
    title, message = ERROR_COPY.get(code, (error.name, "The request could not be completed."))

    # Messages written in this app (abort(..., description=...)) are shown;
    # the library's generic default descriptions are not.
    if error.description and error.description != type(error).description:
        message = error.description

    response = make_response(
        render_template("error.html", code=code, title=title, message=message), code
    )
    response.headers["Cache-Control"] = "no-store"

    retry_after = getattr(error, "retry_after", None)

    if retry_after:
        response.headers["Retry-After"] = str(int(retry_after))

    return response


def visitor_token():
    """The visitor id from the cookie, or None if missing or malformed."""
    token = request.cookies.get(VISITOR_COOKIE, "")

    return token if VISITOR_PATTERN.fullmatch(token) else None


def is_https_request():
    forwarded = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()

    return request.is_secure or forwarded == "https"


def is_same_origin_request():
    """
    True for requests sent by this site's own pages.

    Browsers state where a request came from in Sec-Fetch-Site (it cannot be
    forged by a web page). Older browsers only send Origin, so that is the
    fallback. Requests with neither header (curl, tests) are not browser form
    posts from another site, so they are allowed.
    """
    site = request.headers.get("Sec-Fetch-Site")

    if site is not None:
        return site == "same-origin"

    origin = request.headers.get("Origin")

    if origin is None:
        return True

    return urlparse(origin).netloc == request.host


def ssl_failure(hostname):
    data = ip_ssl_placeholder(hostname)
    data["skipped"] = False
    data["errors"] = ["SSL analysis failed unexpectedly."]
    return data


def rdap_failure(domain):
    return {
        "enabled": True, "supported": True, "found": False, "domain": domain,
        "created": None, "expires": None, "age_days": None, "age_label": None,
        "registrar": None, "error": "Domain age lookup failed unexpectedly.",
    }


def dns_failure(hostname):
    return {
        "domain": hostname,
        "records": {},
        "errors": ["DNS lookup failed unexpectedly."],
    }


def run_in_parallel(jobs):
    """
    Run slow lookups at the same time: total time is the slowest lookup, not
    the sum. jobs = {name: (function, args, fallback)}. If a lookup raises,
    its fallback is used so one failure never breaks the whole report.
    """
    futures = {
        name: _executor.submit(function, *args)
        for name, (function, args, _fallback) in jobs.items()
    }

    outcome = {}

    for name, future in futures.items():
        try:
            outcome[name] = future.result()
        except Exception:
            outcome[name] = jobs[name][2]

    return outcome


@app.route("/", methods=["GET", "POST"])
def home():

    if request.method == "POST":

        enforce_rate_limit("scan")

        url = request.form.get("url", "").strip()

        dns_result = None
        ssl_result = None
        vt_result = None
        rdap_result = None

        if not url:
            result = {"error": "Please enter a URL."}

        elif len(url) > MAX_URL_LENGTH:
            result = {
                "error": (
                    f"URL is too long (maximum {MAX_URL_LENGTH} characters)."
                )
            }

        else:
            result = analyze_url(url)

        if not result.get("error"):

            hostname = result.get("hostname")
            jobs = {}

            if not hostname:
                result = {"error": "Could not determine the hostname."}

            elif is_ip_address(hostname):

                dns_result = {
                    "domain": hostname,
                    "records": {},
                    "errors": [],
                    "message": "DNS lookup is not applicable to an IP address.",
                }
                ssl_result = ip_ssl_placeholder(hostname)

            else:
                jobs["dns"] = (lookup_dns, (hostname,), dns_failure(hostname))
                jobs["ssl"] = (check_ssl_certificate, (hostname,), ssl_failure(hostname))

                if result.get("registered_domain"):
                    jobs["rdap"] = (
                        lookup_domain_age,
                        (result["registered_domain"],),
                        rdap_failure(result["registered_domain"]),
                    )

            # VirusTotal (optional): never sent for private/loopback addresses
            if not result.get("error") and should_check_virustotal(result):
                jobs["vt"] = (lookup_url, (result["url"],), None)

            # DNS, SSL and VirusTotal run at the same time
            if jobs:
                outcome = run_in_parallel(jobs)

                dns_result = outcome.get("dns", dns_result)
                ssl_result = outcome.get("ssl", ssl_result)
                vt_result = outcome.get("vt")
                rdap_result = outcome.get("rdap")

            result = apply_certificate_signals(result, ssl_result)
            result = apply_virustotal_signals(result, vt_result)
            result = apply_domain_age_signals(result, rdap_result)

        # Save hostname/score only (never the full URL). A failure never breaks
        # the scan; the report tells the user whether it was saved.
        token = visitor_token() or secrets.token_urlsafe(24)
        saved_id, skip_reason = save_scan(result, vt_result, visitor=visitor_key(token))

        if saved_id:
            history_note = "Saved to scan history (hostname and score only; the URL is not stored)."
        else:
            history_note = f"Not saved to scan history: {skip_reason}."

        # PDF report data is kept in memory for 15 minutes (never on disk).
        report_token = None

        if not result.get("error"):
            report_token = save_report({
                "result": result,
                "dns": dns_result,
                "ssl": ssl_result,
                "vt": vt_result,
                "rdap": rdap_result,
            })

        response = make_response(render_template(
            "result.html",
            result=result,
            dns_result=dns_result,
            ssl_result=ssl_result,
            vt_result=vt_result,
            rdap_result=rdap_result,
            report_token=report_token,
            history_note=history_note,
        ))

        # The cookie is only set when a scan was actually saved to history.
        if saved_id:
            response.set_cookie(
                VISITOR_COOKIE,
                token,
                max_age=VISITOR_MAX_AGE,
                httponly=True,
                samesite="Lax",
                secure=is_https_request(),
            )

        return response

    return render_template(
        "index.html",
        vt_enabled=bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip()),
        rdap_enabled=rdap_enabled(),
    )


@app.route("/healthz")
def healthz():
    """For Render's health check. Cheap on purpose: no database, no network."""
    return Response("ok\n", mimetype="text/plain", headers={"Cache-Control": "no-store"})


@app.route("/whoami")
def whoami():
    """
    Debug page, OFF unless SHOW_CLIENT_INFO=1: shows which address the server
    sees for you and which process answered. Turn it off again when done.
    """
    if os.getenv("SHOW_CLIENT_INFO", "").strip() != "1":
        abort(404)

    address, source = client_ip()

    response = jsonify({
        "client_ip_used_for_limits": address,
        "taken_from": source,
        "remote_addr": request.remote_addr,
        "x_forwarded_for": request.headers.get("X-Forwarded-For"),
        "cf_connecting_ip": request.headers.get("CF-Connecting-IP"),
        "true_client_ip": request.headers.get("True-Client-IP"),
        "running_on_render": os.getenv("RENDER", "").strip().lower() == "true",
        "process_id": os.getpid(),
        "web_concurrency": os.getenv("WEB_CONCURRENCY"),
    })
    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(
        app.static_folder, "favicon.ico", mimetype="image/x-icon", max_age=86400
    )


@app.route("/report/<token>")
def download_report(token):
    enforce_rate_limit("report")

    data = get_report(token)

    if data is None:
        abort(404, description="This report has expired. Run the scan again to create a new one.")

    try:
        pdf = build_pdf(data)
    except Exception:
        abort(500, description="The report could not be generated.")

    filename = report_filename((data.get("result") or {}).get("hostname"))

    return Response(
        pdf,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@app.route("/history")
def history():
    enforce_rate_limit("history")

    token = visitor_token()
    scans = recent_scans(visitor=visitor_key(token)) if token else []

    response = make_response(render_template(
        "history.html",
        scans=scans,
        history_enabled=history_enabled(),
        history_error=last_error(),
    ))
    response.headers["Cache-Control"] = "private, no-store"

    return response


@app.route("/history/clear", methods=["POST"])
def history_clear():
    enforce_rate_limit("history")

    # Reject cross-site form posts (another website cannot clear the history).
    if not is_same_origin_request():
        abort(403)

    token = visitor_token()

    if token:
        clear_history(visitor=visitor_key(token))

    return redirect(url_for("history"))


if __name__ == "__main__":

    # Debug mode is OFF unless FLASK_DEBUG=1 is set in .env
    debug_mode = os.getenv("FLASK_DEBUG", "0") == "1"

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=debug_mode,
    )
