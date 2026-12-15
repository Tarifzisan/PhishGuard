# PhishGuard

[![CI](https://github.com/Tarifzisan/PhishGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Tarifzisan/PhishGuard/actions/workflows/ci.yml)

**Check a link before you open it.** PhishGuard is a Flask web app that examines a URL for phishing warning signs and produces a readable report with a risk score, the evidence behind it, and a downloadable PDF.

**Live demo:** https://phishguard-qvik.onrender.com *(free hosting: the first request after a quiet period can take up to a minute while the server wakes up)*

![PhishGuard home page](docs/screenshots/home.png)

| Light theme | Dark theme |
|---|---|
| ![Report, light theme](docs/screenshots/report-light.png) | ![Report, dark theme](docs/screenshots/report-dark.png) |

*Screenshots show sample data for a made-up address, not a real scan.*

PhishGuard **never opens the page behind a link**. It only reads the link text, the domain's DNS records and the TLS certificate, and (optionally) asks VirusTotal what it knows about the link.

## What it checks

| Check | What it looks at |
|---|---|
| **Link structure** | Length, HTTP vs HTTPS, unusual ports, `@` tricks, too many subdomains, hyphens, shortened links, suspicious endings (`.xyz`, `.top`, ...) |
| **Keywords** | Whole words such as `login`, `verify`, `secure`, `account` (so `accountants.com` is not flagged) |
| **Brand look-alikes** | Look-alike characters (`paypa1`, `g00gle`), misspellings (`googel`), hyphen tricks (`pay-pal`) and brand names on unrelated domains (`paypal-login.com`) |
| **Domain age** | When the domain was registered (RDAP). Brand-new domains are a strong phishing sign |
| **DNS** | A, AAAA, MX, NS and TXT records, queried in parallel |
| **TLS certificate** | Validity, issuer, hostname match, expiry, TLS version, alternative names, and how recently it was issued |
| **VirusTotal** *(optional)* | Detections from security vendors for the exact link |

A valid certificate does **not** lower the score: most phishing sites have one.

## How the score works

Each warning sign adds points, capped at 100.

| Score | Result |
|---|---|
| 0 to 29 | Low risk |
| 30 to 59 | Medium risk |
| 60 to 100 | High risk |

| Signal | Points |
|---|---|
| Brand look-alike characters / misspelling / brand on another domain | +30 / +25 / +20 |
| Public IP address instead of a domain | +25 |
| Domain registered 7 days ago or less / up to 30 days / up to 90 days | +25 / +15 / +5 |
| Known URL shortener | +20 |
| `@` before the hostname, Punycode (look-alike domain) | +15 each |
| Long URL, no HTTPS, too many subdomains | +10 each |
| Suspicious words (+5 each, max +20), hyphen, odd port, suspicious ending | +5 each |
| Certificate issued 7 days ago or less (+10 more together with suspicious words) | +5 |
| VirusTotal: 5+ malicious / 1 to 4 malicious / only suspicious | +60 / +30 / +10 |

A low score means few warning signs were found. It never proves a link is safe.

## How a scan works

1. The URL is parsed and scored offline (instant).
2. DNS, the TLS certificate, the domain's registration date and VirusTotal are queried **at the same time**, so a scan takes as long as the slowest lookup, not the sum. DNS and certificate results are cached for 5 minutes.
3. The signals are combined into one score and one report. The report can be downloaded as a PDF.

## Privacy and security design

- **The linked page is never opened.** The certificate check connects only to public addresses: the hostname is resolved first, anything private or internal is refused, and the connection goes to the address that was checked (protection against SSRF and DNS rebinding).
- **Links are not stored.** History keeps only the hostname, score, risk level and date. Each browser gets a random anonymous cookie, only a hash of it is stored, and a visitor can read and clear only their own history.
- **Reports live in memory for 15 minutes**, behind a random token, and are never written to disk.
- **Possibly malicious links are never clickable** in the report or the PDF.
- **Domain age sends only the registered domain name** (for example `example.com`, never the link) to that domain's own registry, found through IANA's official list. The home page says so, and `RDAP_ENABLED=0` turns it off.
- **VirusTotal is opt-in.** Only when an API key is set is the link looked up there; private addresses and `#fragments` are never sent, and the home page says so.
- **Hardening:** rate limiting per visitor, strict Content-Security-Policy and other security headers, same-origin checks on state-changing requests, input length limits, and error pages that never show internals.

## Run it locally

Requires Python 3.12 or newer.

```cmd
git clone https://github.com/Tarifzisan/PhishGuard.git
cd PhishGuard
python -m venv venv
venv\Scripts\activate.bat
python -m pip install -r requirements.txt
copy .env.example .env
python app.py
```

On macOS or Linux use `source venv/bin/activate` and `cp .env.example .env`. Then open http://127.0.0.1:5000.

Run the tests with `python -m pytest`. They need no internet connection.

## Configuration

Settings are environment variables (a `.env` file works locally). All are optional.

| Variable | Default | Purpose |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | empty | Turns on the VirusTotal section (free key at virustotal.com) |
| `VIRUSTOTAL_RATE_LIMIT_PER_MIN` | `4` | Stays inside VirusTotal's free tier |
| `RDAP_ENABLED` | `1` | `0` turns the domain age lookup off |
| `PHISHGUARD_HISTORY` | `1` | `0` turns scan history off |
| `PHISHGUARD_DB` | `data/phishguard.db` | History database file |
| `RATE_LIMIT_ENABLED` | `1` | `0` turns rate limiting off |
| `RATE_LIMIT_SCAN_PER_MIN` / `_PER_HOUR` | `6` / `60` | Scans allowed per visitor |
| `TRUSTED_PROXY_HOPS` | `1` | Proxies in front of the app. Use `0` when the app is reached directly |
| `CLIENT_IP_HEADER` | empty | Header holding the visitor address (Render is detected automatically) |
| `FLASK_DEBUG` | `0` | Never enable on a public server |

## Deploy on Render

| Setting | Value |
|---|---|
| Build command | `pip install -r requirements.txt` |
| Start command | `gunicorn app:app --workers 1 --threads 8` |
| Health check path | `/healthz` |

Keep **one worker**: reports, caches and rate-limit counters live in the memory of a single process. Add `VIRUSTOTAL_API_KEY` as an environment variable (never commit it). On the free plan the disk is temporary, so scan history is lost when the service restarts or redeploys.

## Project structure

```text
app.py                 Flask routes, security headers, error pages, rate limiting
modules/
  analyzer.py          URL heuristics, brand look-alikes, score
  dns_lookup.py        Parallel DNS queries (cached)
  ssl_checker.py       TLS certificate analysis with an SSRF guard (cached)
  domain_age.py        Domain registration date through RDAP (cached)
  virustotal.py        VirusTotal lookup (rate limited, cached)
  history.py           Per-visitor scan history (SQLite)
  report.py            PDF report (ReportLab) and short-lived report store
  ratelimit.py         Sliding-window rate limiter
  cache.py             Small TTL cache
templates/             Jinja templates (base, home, report, history, error)
static/                Stylesheet, theme switch, favicon
tests/                 pytest suite
```

## Limitations

- It is **heuristic**: it reports warning signs, not verdicts. Legitimate sites can be flagged and clever phishing sites can score low.
- It has **not yet been measured** against a labelled dataset of known good and bad links, so the weights are reasoned, not calibrated.
- It does not read the page content or follow redirects.
- Domain age is only available for endings whose registry offers RDAP; many country domains do not, and then no penalty is applied. A brand-new but legitimate site can still be flagged.
- Look-alike detection of non-Latin characters is limited to flagging Punycode.
- The PDF uses built-in fonts, so non-Latin text shows as `?`.
- The brand list is short and can be extended in `modules/analyzer.py`.

## Roadmap

- Following redirects safely, to reveal where a shortened link really goes
- Calibrating the weights against known good and bad links
- Bangla interface

## Built with

Python, Flask, dnspython, tldextract, ReportLab, SQLite, gunicorn, pytest. Started as a hands-on project for learning Python and practical web security.

*PhishGuard is an educational tool. Do not rely on it as your only protection.*
