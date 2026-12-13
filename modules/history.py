"""
Scan history (SQLite, standard library only), kept PER VISITOR.

Privacy: full URLs are NEVER stored. Only the hostname, score, risk level,
a few counters and the scan time are saved, in a file on the server.
Every browser gets a random anonymous id (a cookie). Only a SHA-256 hash of
that id is stored, and each visitor can read and clear only their own rows.
History is skipped for private/loopback addresses and for failed scans, and
it can be turned off with PHISHGUARD_HISTORY=0.

History must never break a scan, so every database error is swallowed.
"""

import hashlib
import logging
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from modules.virustotal import NON_PUBLIC_IP_TYPES

log = logging.getLogger("phishguard.history")

MAX_ROWS = 200          # kept per visitor
MAX_TOTAL_ROWS = 5000   # kept in the whole database
DEFAULT_LIMIT = 100

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    hostname TEXT NOT NULL,
    score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    indicator_count INTEGER NOT NULL,
    brand_match TEXT,
    vt_malicious INTEGER,
    visitor TEXT NOT NULL DEFAULT ''
)
"""

# Columns shown to the page (never the visitor hash)
PUBLIC_COLUMNS = (
    "id, scanned_at, hostname, score, risk_level, indicator_count, "
    "brand_match, vt_malicious"
)


_last_error = None  # most recent failure, shown on the history page


def last_error():
    return _last_error


def _failed(error):
    """Never break a scan, but never hide the reason either."""
    global _last_error

    _last_error = f"{type(error).__name__}: {error}"

    log.warning(
        "Scan history problem: %s (database file: %s)", _last_error, _db_path()
    )


def _succeeded():
    global _last_error
    _last_error = None


def history_enabled():
    return os.getenv("PHISHGUARD_HISTORY", "1").strip() != "0"


def _db_path():
    custom = os.getenv("PHISHGUARD_DB", "").strip()

    if custom:
        return custom

    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(project_root, "data", "phishguard.db")


def visitor_key(token):
    """What is stored for a visitor: a hash, never the cookie value itself."""
    return hashlib.sha256(("phishguard-visitor:" + str(token)).encode("utf-8")).hexdigest()


def _ensure_schema(connection):
    """Create the table, and upgrade databases made before per-visitor history."""
    connection.execute(SCHEMA)

    columns = {row["name"] for row in connection.execute("PRAGMA table_info(scans)")}

    if "visitor" not in columns:
        try:
            connection.execute(
                "ALTER TABLE scans ADD COLUMN visitor TEXT NOT NULL DEFAULT ''"
            )
        except sqlite3.OperationalError:
            pass  # another request upgraded it at the same moment

    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_scans_visitor ON scans (visitor, id)"
    )


def _connect():
    path = _db_path()
    folder = os.path.dirname(path)

    if folder:
        os.makedirs(folder, exist_ok=True)

    connection = sqlite3.connect(path, timeout=5)
    connection.row_factory = sqlite3.Row
    _ensure_schema(connection)

    return connection


def save_scan(result, vt_result=None, *, visitor=""):
    """
    Save one scan. Returns (row_id, reason): row_id is None when nothing was
    saved, and reason then says why, so the report page can tell the user.
    """
    if not history_enabled():
        return None, "scan history is turned off (PHISHGUARD_HISTORY=0)"

    if not result or result.get("error") or not result.get("hostname"):
        return None, "the URL could not be analyzed"

    if result.get("ip_type") in NON_PUBLIC_IP_TYPES:
        return None, "private and local addresses are never saved"

    vt_malicious = None

    if (
        vt_result
        and vt_result.get("enabled")
        and vt_result.get("found")
        and not vt_result.get("error")
    ):
        vt_malicious = int(vt_result.get("malicious", 0))

    try:
        with closing(_connect()) as connection, connection:

            cursor = connection.execute(
                "INSERT INTO scans (scanned_at, hostname, score, risk_level, "
                "indicator_count, brand_match, vt_malicious, visitor) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    str(result["hostname"])[:253],
                    int(result.get("score", 0)),
                    str(result.get("risk_level", "Low")),
                    len(result.get("indicators") or []),
                    result.get("brand_match"),
                    vt_malicious,
                    visitor,
                ),
            )

            # Keep each visitor's newest rows, then cap the whole database.
            connection.execute(
                "DELETE FROM scans WHERE visitor = ? AND id NOT IN "
                "(SELECT id FROM scans WHERE visitor = ? ORDER BY id DESC LIMIT ?)",
                (visitor, visitor, MAX_ROWS),
            )
            connection.execute(
                "DELETE FROM scans WHERE id NOT IN "
                "(SELECT id FROM scans ORDER BY id DESC LIMIT ?)",
                (MAX_TOTAL_ROWS,),
            )

            row_id = cursor.lastrowid

        _succeeded()
        return row_id, None

    except (sqlite3.Error, OSError) as error:
        _failed(error)
        return None, "the history database could not be written (see the warning in the terminal)"


def record_scan(result, vt_result=None, *, visitor=""):
    """Save one scan. Returns the new row id, or None if nothing was saved."""
    return save_scan(result, vt_result, visitor=visitor)[0]


def recent_scans(limit=DEFAULT_LIMIT, *, visitor=""):
    """One visitor's scans, newest first. [] if history is off or unavailable."""
    if not history_enabled():
        return []

    try:
        with closing(_connect()) as connection:
            rows = connection.execute(
                f"SELECT {PUBLIC_COLUMNS} FROM scans WHERE visitor = ? "
                "ORDER BY id DESC LIMIT ?",
                (visitor, int(limit)),
            ).fetchall()

        return [dict(row) for row in rows]

    except (sqlite3.Error, OSError) as error:
        _failed(error)
        return []


def clear_history(*, visitor=""):
    """Delete ONE visitor's scans. Returns how many rows were removed."""
    try:
        with closing(_connect()) as connection, connection:
            return connection.execute(
                "DELETE FROM scans WHERE visitor = ?", (visitor,)
            ).rowcount

    except (sqlite3.Error, OSError) as error:
        _failed(error)
        return 0


def diagnose():
    """
    Check the history database like the app uses it: write a test row, read it
    back through a NEW connection (proves the commit worked), then delete it.
    """
    info = {
        "enabled": history_enabled(),
        "PHISHGUARD_HISTORY": os.getenv("PHISHGUARD_HISTORY"),
        "PHISHGUARD_DB": os.getenv("PHISHGUARD_DB"),
        "path": _db_path(),
        "ok": False,
        "rows": None,
        "error": None,
    }

    if not info["enabled"]:
        return info

    try:
        with closing(_connect()) as writer, writer:
            info["rows"] = writer.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            test_id = writer.execute(
                "INSERT INTO scans (scanned_at, hostname, score, risk_level, "
                "indicator_count) VALUES ('test', 'diagnose.test', 0, 'Low', 0)"
            ).lastrowid

        with closing(_connect()) as reader:
            saved = reader.execute(
                "SELECT COUNT(*) FROM scans WHERE id = ?", (test_id,)
            ).fetchone()[0] == 1

        with closing(_connect()) as cleaner, cleaner:
            cleaner.execute("DELETE FROM scans WHERE id = ?", (test_id,))

        info["ok"] = saved

        if not saved:
            info["error"] = "A test row was written but could not be read back."

    except (sqlite3.Error, OSError) as error:
        info["error"] = f"{type(error).__name__}: {error}"

    return info


if __name__ == "__main__":
    try:
        from dotenv import load_dotenv

        load_dotenv()  # read .env exactly like the app does
    except ImportError:
        pass

    for key, value in diagnose().items():
        print(f"{key:19}: {value}")
