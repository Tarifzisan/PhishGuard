"""
PDF report generation for PhishGuard (ReportLab).

- build_pdf(data) turns a finished scan into PDF bytes.
- save_report()/get_report() keep the scan data IN MEMORY ONLY for a short
  time (15 minutes), under a random token, so the "Download PDF" link can
  fetch it. Nothing is written to disk.

Text safety: every value is XML-escaped (URLs contain '&') and characters the
built-in PDF fonts cannot draw are replaced with '?'. URLs are printed as
plain text, never as clickable links.
"""

import copy
import io
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

REPORT_TTL = 900      # seconds a report stays downloadable
MAX_REPORTS = 100
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,64}")

NAVY = colors.HexColor("#0b1b2e")
MUTED = colors.HexColor("#5b6b80")
ACCENT = colors.HexColor("#0f9f6e")
LINE = colors.HexColor("#d5dce6")
TRACK = colors.HexColor("#e6ebf2")

LEVEL_COLORS = {
    "Low": colors.HexColor("#0f9f6e"),
    "Medium": colors.HexColor("#d98a00"),
    "High": colors.HexColor("#d63a4e"),
}

_store = {}
_lock = threading.Lock()
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


# ---------------------------------------------------------------------------
# In-memory store
# ---------------------------------------------------------------------------

def save_report(data):
    """Keep scan data for REPORT_TTL seconds. Returns a random token."""
    token = secrets.token_urlsafe(16)
    now = time.monotonic()

    with _lock:
        for key in [k for k, (expires, _) in _store.items() if expires <= now]:
            del _store[key]

        while len(_store) >= MAX_REPORTS:
            oldest = min(_store, key=lambda k: _store[k][0])
            del _store[oldest]

        _store[token] = (now + REPORT_TTL, copy.deepcopy(data))

    return token


def get_report(token):
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        return None

    with _lock:
        entry = _store.get(token)

        if not entry or entry[0] <= time.monotonic():
            _store.pop(token, None)
            return None

        return copy.deepcopy(entry[1])


def report_filename(hostname, now=None):
    safe = re.sub(r"[^a-z0-9.-]", "_", str(hostname or "report").lower())[:60]
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%d")

    return f"phishguard-report-{safe or 'report'}-{stamp}.pdf"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _drawable(char):
    try:
        char.encode("cp1252")
        return True
    except UnicodeEncodeError:
        return False


def _t(value, default="-"):
    """Escape a value for a ReportLab Paragraph."""
    if value is None or value == "":
        return default

    text = _CONTROL.sub("", str(value))
    text = "".join(c if _drawable(c) else "?" for c in text)

    return escape(text)


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _styles():
    base = getSampleStyleSheet()["Normal"]

    def make(name, **kw):
        return ParagraphStyle(name, parent=base, **kw)

    return {
        "brand": make("brand", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=ACCENT),
        "title": make("title", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=NAVY),
        "meta": make("meta", fontSize=8.5, leading=11, textColor=MUTED),
        "heading": make("heading", fontName="Helvetica-Bold", fontSize=12, leading=15,
                        textColor=NAVY, spaceBefore=14, spaceAfter=5, keepWithNext=1),
        "label": make("label", fontName="Helvetica-Bold", fontSize=8.5, leading=12, textColor=MUTED),
        "value": make("value", fontSize=9, leading=12, textColor=NAVY, wordWrap="CJK"),
        "bullet": make("bullet", fontSize=9, leading=12.5, leftIndent=12, bulletIndent=2,
                       textColor=NAVY, spaceAfter=2, wordWrap="CJK"),
        "small": make("small", fontSize=8, leading=11, textColor=MUTED, wordWrap="CJK"),
        "level": make("level", fontName="Helvetica-Bold", fontSize=18, leading=22),
        "score": make("score", fontName="Helvetica-Bold", fontSize=18, leading=22,
                      alignment=TA_RIGHT, textColor=NAVY),
    }


def _kv(rows, st, width):
    """Two-column label/value table. Values must already be escaped."""
    data = [
        [Paragraph(_t(label), st["label"]), Paragraph(value, st["value"])]
        for label, value in rows
    ]

    table = Table(data, colWidths=[44 * mm, width - 44 * mm])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
    ]))

    return table


def _score_bar(score, color, width):
    score = max(0, min(100, score))

    if score in (0, 100):
        table = Table([[""]], colWidths=[width], rowHeights=[4 * mm])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), color if score == 100 else TRACK),
        ]))
        return table

    filled = width * score / 100
    table = Table([["", ""]], colWidths=[filled, width - filled], rowHeights=[4 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), color),
        ("BACKGROUND", (1, 0), (1, 0), TRACK),
    ]))

    return table


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(
        18 * mm, 10 * mm,
        "PhishGuard - heuristic URL analysis. A low score does not guarantee a URL is safe.",
    )
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

def _bullets(items, st):
    return [Paragraph(_t(item), st["bullet"], bulletText="\u2022") for item in items]


def _dns_section(dns, st, width):
    if not dns:
        return []

    story = [Paragraph("DNS Records", st["heading"])]

    if dns.get("message"):
        story.append(Paragraph(_t(dns["message"]), st["value"]))
        return story

    records = dns.get("records") or {}
    rows = []

    for record_type in ["A", "AAAA", "MX", "NS", "TXT"]:
        values = (records.get(record_type) or [])[:20]
        rows.append((
            f"{record_type} records",
            "<br/>".join(_t(v) for v in values) if values else "No records found.",
        ))

    if dns.get("parent_domain"):
        rows.append((
            "Source",
            f"A and AAAA from {_t(dns.get('domain'))}; MX, NS and TXT from "
            f"{_t(dns['parent_domain'])} (registered domain)",
        ))

    if dns.get("errors"):
        rows.append(("Warnings", "<br/>".join(_t(e) for e in dns["errors"])))

    story.append(_kv(rows, st, width))
    return story


def _ssl_section(ssl, st, width):
    if not ssl:
        return []

    story = [Paragraph("SSL Certificate Analysis", st["heading"])]

    if ssl.get("skipped"):
        story.append(Paragraph(
            "SSL certificate analysis was not performed because the target "
            "is an IP address.", st["value"]))
        return story

    if ssl.get("valid"):
        status = "Valid"
    elif ssl.get("blocked"):
        status = "Scan blocked"
    else:
        status = "Verification failed"

    days = ssl.get("days_remaining")
    age = ssl.get("certificate_age_days")
    sans = ssl.get("san_domains") or []
    shown = ", ".join(_t(s) for s in sans[:25])

    if len(sans) > 25:
        shown += f" (+{len(sans) - 25} more)"

    chain = (
        f"Available ({_t(ssl.get('chain_length'))} certificates)"
        if ssl.get("chain_available") else "Unavailable"
    )

    rows = [
        ("Certificate status", _t(status)),
        ("Hostname match", "Matched" if ssl.get("hostname_match") else "Not verified"),
        ("Issuer", _t(ssl.get("issuer"))),
        ("Subject", _t(ssl.get("subject"))),
        ("Valid from", _t(ssl.get("valid_from"))),
        ("Valid until", _t(ssl.get("valid_until"))),
        ("Certificate age", f"{age} days" if age is not None else "-"),
        ("Days remaining", f"{days} days" if days is not None else "-"),
        ("Expiry status", _t(ssl.get("expiry_status"))),
        ("TLS version", _t(ssl.get("tls_version"))),
        ("Connected IP", _t(ssl.get("resolved_ip"))),
        ("Subject alt. names", shown or "-"),
        ("Certificate chain", chain),
    ]

    if ssl.get("errors"):
        rows.append(("Warnings", "<br/>".join(_t(e) for e in ssl["errors"])))

    story.append(_kv(rows, st, width))
    return story


def _vt_section(vt, st, width):
    if not vt or not vt.get("enabled"):
        return []

    story = [Paragraph("VirusTotal Reputation", st["heading"])]

    if vt.get("error"):
        story.append(Paragraph(f"Lookup unavailable: {_t(vt['error'])}", st["value"]))

    elif not vt.get("found"):
        story.append(Paragraph(
            "This URL has not been analyzed by VirusTotal yet, so there is no "
            "verdict. This does not mean it is safe.", st["value"]))

    else:
        rows = [
            ("Malicious", _t(vt.get("malicious"))),
            ("Suspicious", _t(vt.get("suspicious"))),
            ("Harmless", _t(vt.get("harmless"))),
            ("Undetected", _t(vt.get("undetected"))),
            ("Last analysis", _t(vt.get("last_analysis_date"), "Unknown")),
        ]

        if vt.get("permalink"):
            rows.append(("Full report", _t(vt["permalink"])))

        story.append(_kv(rows, st, width))

    story.append(Spacer(1, 3))
    story.append(Paragraph(
        "The URL was looked up on VirusTotal, a third-party service. Zero "
        "detections does not prove that a URL is safe.", st["small"]))

    return story


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def build_pdf(data):
    """Return the PDF report as bytes."""
    data = data or {}
    result = data.get("result") or {}

    st = _styles()
    # Frame inner width: page minus margins minus the frame's 6pt padding per side
    width = A4[0] - 36 * mm - 12

    level = str(result.get("risk_level") or "Low").lower().replace(" risk", "").strip().capitalize()
    color = LEVEL_COLORS.get(level, LEVEL_COLORS["Low"])
    score = _int(result.get("score"))

    story = [
        Paragraph("PhishGuard", st["brand"]),
        Paragraph("URL Security Analysis Report", st["title"]),
        Paragraph(
            "Generated " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            st["meta"],
        ),
        Spacer(1, 10),
    ]

    # Risk summary
    summary = Table(
        [[
            Paragraph(
                f"{_t(level).upper()} RISK",
                ParagraphStyle("lv", parent=st["level"], textColor=color),
            ),
            Paragraph(f"{score}/100", st["score"]),
        ]],
        colWidths=[width * 0.6, width * 0.4],
    )
    summary.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
    ]))

    story += [summary, Spacer(1, 4), _score_bar(score, color, width)]

    # Target
    rows = [
        ("Analyzed URL", _t(result.get("url"))),
        ("Hostname", _t(result.get("hostname"))),
        ("IP classification", _t(result.get("ip_type"))),
        ("Protocol", _t(str(result.get("scheme") or "").upper())),
        ("Port", _t(result.get("port"), "Not specified")),
        ("Path", _t(result.get("path"), "/")),
    ]

    if result.get("brand_match"):
        rows.append(("Brand match", _t(result["brand_match"])))

    rdap = data.get("rdap") or {}

    if rdap.get("found"):
        rows.append(("Domain registered", f"{_t(rdap.get('created'))} ({_t(rdap.get('age_label'))})"))

        if rdap.get("registrar"):
            rows.append(("Registrar", _t(rdap["registrar"])))

    story += [Paragraph("Target Information", st["heading"]), _kv(rows, st, width)]

    # Indicators
    story.append(Paragraph("Detected Indicators", st["heading"]))

    indicators = result.get("indicators") or []

    if indicators:
        story += _bullets(indicators, st)
    else:
        story.append(Paragraph(
            "No suspicious indicators were detected by the current analysis "
            "rules. This does not guarantee that the URL is safe.", st["value"]))

    # Sections
    story += _dns_section(data.get("dns"), st, width)
    story += _ssl_section(data.get("ssl"), st, width)
    story += _vt_section(data.get("vt"), st, width)

    # Notes
    notes = result.get("notes") or []

    if notes:
        story.append(Paragraph("Analysis Notes", st["heading"]))
        story += _bullets(notes, st)

    story += [
        Spacer(1, 14),
        Paragraph(
            "PhishGuard uses heuristic-based analysis. A low risk score does "
            "not guarantee that a URL is safe. The analyzed URL is shown as "
            "plain text on purpose: do not open links you suspect are malicious.",
            st["small"],
        ),
    ]

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title="PhishGuard Analysis Report",
        author="PhishGuard",
    )
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)

    return buffer.getvalue()
