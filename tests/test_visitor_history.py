"""History is private to each browser: your scans never appear for someone else."""

import sqlite3

import pytest

import app as appmod
from modules import history


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def sample(host="example.com", **extra):
    data = {"url": f"https://{host}/x?token=abc", "hostname": host, "score": 5,
            "risk_level": "Low", "indicators": [], "ip_type": "Domain Name", "brand_match": None}
    data.update(extra)
    return data


def fake_ssl(host):
    return {"domain": host, "valid": False, "issuer": None, "subject": None, "valid_from": None,
            "valid_until": None, "days_remaining": None, "certificate_age_days": None,
            "hostname_match": False, "expiry_status": "Unknown", "tls_version": None,
            "san_domains": [], "chain_length": None, "chain_available": False,
            "resolved_ip": None, "blocked": False, "errors": ["offline test"]}


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    monkeypatch.delenv("PHISHGUARD_HISTORY", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(appmod, "lookup_dns", lambda d: {"domain": d, "records": {}, "errors": []})
    monkeypatch.setattr(appmod, "check_ssl_certificate", fake_ssl)
    return tmp_path / "t.db"


def browser():
    """A separate browser = a separate cookie jar."""
    return appmod.app.test_client()


def scan(client, url, **kwargs):
    return client.post("/", data={"url": url}, **kwargs)


def history_page(client):
    return client.get("/history").get_data(as_text=True)


# ---------------------------------------------------------------------------
# The exact scenario: you and a friend use the same website
# ---------------------------------------------------------------------------

def test_a_friend_does_not_see_my_history_and_i_do_not_see_theirs():
    me, friend = browser(), browser()

    scan(me, "https://example.com")
    scan(friend, "https://github.com")

    mine, theirs = history_page(me), history_page(friend)

    assert "example.com" in mine and "github.com" not in mine
    assert "github.com" in theirs and "example.com" not in theirs


def test_a_friend_who_never_scanned_sees_an_empty_history():
    scan(browser(), "https://example.com")

    assert "No scans yet" in history_page(browser())


def test_clearing_my_history_does_not_touch_my_friends():
    me, friend = browser(), browser()
    scan(me, "https://example.com")
    scan(friend, "https://github.com")

    assert me.post("/history/clear").status_code == 302

    assert "No scans yet" in history_page(me)
    assert "github.com" in history_page(friend)


def test_my_history_survives_more_scans_by_others():
    me, friend = browser(), browser()
    scan(me, "https://example.com")

    for i in range(5):
        scan(friend, f"https://site{i}.com")

    page = history_page(me)

    assert "example.com" in page and "site0.com" not in page


def test_same_browser_keeps_its_history_across_scans():
    me = browser()
    scan(me, "https://example.com")
    scan(me, "https://github.com")

    page = history_page(me)

    assert "example.com" in page and "github.com" in page


# ---------------------------------------------------------------------------
# The cookie
# ---------------------------------------------------------------------------

def cookie_header(response):
    return " ".join(response.headers.getlist("Set-Cookie"))


def test_cookie_is_httponly_samesite_and_not_secure_on_http():
    header = cookie_header(scan(browser(), "https://example.com"))

    assert "pg_visitor=" in header and "HttpOnly" in header and "SameSite=Lax" in header
    assert "Secure" not in header


def test_cookie_is_secure_behind_an_https_proxy():
    header = cookie_header(scan(browser(), "https://example.com", headers={"X-Forwarded-Proto": "https"}))

    assert "Secure" in header


def test_database_never_contains_the_cookie_value(isolated):
    response = scan(browser(), "https://example.com")
    token = cookie_header(response).split("pg_visitor=")[1].split(";")[0]

    assert len(token) >= 32
    assert token.encode() not in isolated.read_bytes()
    assert history.visitor_key(token).encode() in isolated.read_bytes()


def test_a_leaked_database_hash_cannot_be_used_as_a_cookie(isolated):
    victim = browser()
    scan(victim, "https://example.com")
    stored_hash = sqlite3.connect(isolated).execute("SELECT visitor FROM scans").fetchone()[0]

    attacker = browser()
    attacker.set_cookie("pg_visitor", stored_hash[:48])

    assert "example.com" not in history_page(attacker)


@pytest.mark.parametrize("value", ["", "short", "x" * 100, "../../etc/passwd", "a b c " * 8, "<script>"])
def test_malformed_cookie_is_ignored(value):
    client = browser()
    client.set_cookie("pg_visitor", value)

    assert "No scans yet" in history_page(client)


def test_a_new_valid_cookie_is_issued_after_a_malformed_one():
    client = browser()
    client.set_cookie("pg_visitor", "short")

    header = cookie_header(scan(client, "https://example.com"))

    assert "pg_visitor=" in header and "pg_visitor=short" not in header
    assert "example.com" in history_page(client)


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://192.168.1.5/", "javascript:alert(1)"])
def test_no_cookie_is_set_when_nothing_is_saved(url):
    assert "pg_visitor" not in cookie_header(scan(browser(), url))


def test_no_cookie_when_history_is_turned_off(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_HISTORY", "0")

    assert "pg_visitor" not in cookie_header(scan(browser(), "https://example.com"))


def test_history_page_is_not_cacheable():
    assert "no-store" in browser().get("/history").headers["Cache-Control"]


# ---------------------------------------------------------------------------
# Database layer
# ---------------------------------------------------------------------------

def test_module_keeps_visitors_apart():
    a, b = history.visitor_key("a" * 32), history.visitor_key("b" * 32)
    history.record_scan(sample("one.com"), visitor=a)
    history.record_scan(sample("two.com"), visitor=b)

    assert [s["hostname"] for s in history.recent_scans(visitor=a)] == ["one.com"]
    assert [s["hostname"] for s in history.recent_scans(visitor=b)] == ["two.com"]


def test_visitor_hash_is_never_returned_to_the_page():
    history.record_scan(sample(), visitor=history.visitor_key("a" * 32))

    assert "visitor" not in history.recent_scans(visitor=history.visitor_key("a" * 32))[0]


def test_visitor_key_is_stable_and_not_the_token():
    token = "t" * 32

    assert history.visitor_key(token) == history.visitor_key(token)
    assert history.visitor_key(token) != history.visitor_key("u" * 32)
    assert token not in history.visitor_key(token)


def test_clear_only_removes_one_visitor():
    a, b = history.visitor_key("a" * 32), history.visitor_key("b" * 32)
    history.record_scan(sample(), visitor=a)
    history.record_scan(sample(), visitor=b)

    assert history.clear_history(visitor=a) == 1
    assert history.recent_scans(visitor=a) == [] and len(history.recent_scans(visitor=b)) == 1


def test_pruning_is_per_visitor(monkeypatch):
    monkeypatch.setattr(history, "MAX_ROWS", 3)
    a, b = history.visitor_key("a" * 32), history.visitor_key("b" * 32)

    for i in range(5):
        history.record_scan(sample(f"a{i}.com"), visitor=a)
    for i in range(2):
        history.record_scan(sample(f"b{i}.com"), visitor=b)

    assert [s["hostname"] for s in history.recent_scans(visitor=a)] == ["a4.com", "a3.com", "a2.com"]
    assert len(history.recent_scans(visitor=b)) == 2      # not pruned by A's activity


def test_whole_database_is_capped(monkeypatch):
    monkeypatch.setattr(history, "MAX_TOTAL_ROWS", 4)

    for i in range(10):
        history.record_scan(sample(f"s{i}.com"), visitor=history.visitor_key(f"{i:032d}"))

    total = sqlite3.connect(history._db_path()).execute("SELECT COUNT(*) FROM scans").fetchone()[0]

    assert total == 4


def test_old_shared_database_is_upgraded_and_old_rows_stay_hidden(isolated):
    # A database created before per-visitor history existed (no "visitor" column)
    old = sqlite3.connect(isolated)
    old.execute("""CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, scanned_at TEXT NOT NULL,
                   hostname TEXT NOT NULL, score INTEGER NOT NULL, risk_level TEXT NOT NULL,
                   indicator_count INTEGER NOT NULL, brand_match TEXT, vt_malicious INTEGER)""")
    old.execute("INSERT INTO scans (scanned_at, hostname, score, risk_level, indicator_count) "
                "VALUES ('2026-01-01', 'old-shared.com', 1, 'Low', 0)")
    old.commit(); old.close()

    visitor = history.visitor_key("v" * 32)

    assert history.record_scan(sample("new.com"), visitor=visitor)         # migration runs here
    assert [s["hostname"] for s in history.recent_scans(visitor=visitor)] == ["new.com"]

    columns = {row[1] for row in sqlite3.connect(isolated).execute("PRAGMA table_info(scans)")}
    assert "visitor" in columns


def test_old_rows_are_not_shown_to_browsers(isolated):
    history.record_scan(sample("legacy.com"))                              # saved without a visitor

    assert "legacy.com" not in history_page(browser())


def test_diagnose_still_works():
    info = history.diagnose()

    assert info["ok"] and info["error"] is None
