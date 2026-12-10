import pytest

from modules import history


@pytest.fixture(autouse=True)
def db(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    monkeypatch.setenv("PHISHGUARD_DB", str(path))
    monkeypatch.delenv("PHISHGUARD_HISTORY", raising=False)
    return path


def sample(host="example.com", score=10, level="Low", **extra):
    data = {
        "url": f"https://{host}/secret/path?token=abc123",
        "hostname": host,
        "score": score,
        "risk_level": level,
        "indicators": ["a", "b"],
        "ip_type": "Domain Name",
        "brand_match": None,
    }
    data.update(extra)
    return data


def test_record_and_read_back():
    row_id = history.record_scan(sample(score=40, level="Medium", brand_match="paypal"))

    scans = history.recent_scans()

    assert row_id is not None and len(scans) == 1
    assert scans[0]["hostname"] == "example.com"
    assert scans[0]["score"] == 40
    assert scans[0]["risk_level"] == "Medium"
    assert scans[0]["indicator_count"] == 2
    assert scans[0]["brand_match"] == "paypal"
    assert scans[0]["vt_malicious"] is None
    assert scans[0]["scanned_at"].endswith("UTC")


def test_full_url_is_never_stored(db):
    history.record_scan(sample())

    raw = db.read_bytes()
    columns = set(history.recent_scans()[0])

    assert "url" not in columns
    assert b"abc123" not in raw
    assert b"/secret/path" not in raw
    assert b"https://" not in raw
    assert b"example.com" in raw  # the hostname is stored


def test_failed_scans_are_not_recorded():
    assert history.record_scan({"error": "bad"}) is None
    assert history.record_scan(None) is None
    assert history.recent_scans() == []


@pytest.mark.parametrize("ip_type", ["Private IP", "Loopback IP", "Link-local IP", "Reserved IP"])
def test_non_public_hosts_are_not_recorded(ip_type):
    assert history.record_scan(sample(host="192.168.1.5", ip_type=ip_type)) is None
    assert history.recent_scans() == []


def test_public_ip_is_recorded():
    assert history.record_scan(sample(host="8.8.8.8", ip_type="Public (Global) IP"))


def test_virustotal_count_saved_only_when_found():
    history.record_scan(sample("a.example.com"), {"enabled": True, "found": True, "malicious": 7})
    history.record_scan(sample("b.example.com"), {"enabled": True, "found": False})
    history.record_scan(sample("c.example.com"), {"enabled": True, "found": True, "error": "x", "malicious": 9})
    history.record_scan(sample("d.example.com"), None)

    by_host = {s["hostname"]: s["vt_malicious"] for s in history.recent_scans()}

    assert by_host == {
        "a.example.com": 7,
        "b.example.com": None,
        "c.example.com": None,
        "d.example.com": None,
    }


def test_newest_first():
    history.record_scan(sample("first.com"))
    history.record_scan(sample("second.com"))

    assert [s["hostname"] for s in history.recent_scans()] == ["second.com", "first.com"]


def test_old_rows_are_pruned(monkeypatch):
    monkeypatch.setattr(history, "MAX_ROWS", 3)

    for name in ["a", "b", "c", "d", "e"]:
        history.record_scan(sample(f"{name}.com"))

    assert [s["hostname"] for s in history.recent_scans()] == ["e.com", "d.com", "c.com"]


def test_clear_history():
    history.record_scan(sample("a.com"))
    history.record_scan(sample("b.com"))

    assert history.clear_history() == 2
    assert history.recent_scans() == []


def test_history_can_be_disabled(monkeypatch, db):
    monkeypatch.setenv("PHISHGUARD_HISTORY", "0")

    assert history.record_scan(sample()) is None
    assert history.recent_scans() == []
    assert not db.exists()


def test_database_errors_never_raise(tmp_path, monkeypatch):
    # A directory instead of a file makes SQLite fail to open the database.
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path))

    assert history.record_scan(sample()) is None
    assert history.recent_scans() == []
    assert history.clear_history() == 0


# ---------- Failures must be visible, not silent ----------

def test_failure_is_remembered_and_logged(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path))  # a directory: cannot be opened as a database
    history._last_error = None

    with caplog.at_level("WARNING", logger="phishguard.history"):
        assert history.record_scan(sample()) is None

    assert history.last_error() and "OperationalError" in history.last_error()
    assert "Scan history problem" in caplog.text
    assert "abc123" not in caplog.text and "secret" not in caplog.text  # no URL data in logs


def test_error_clears_after_a_successful_save(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path))
    history.record_scan(sample())
    assert history.last_error()

    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "ok.db"))
    assert history.record_scan(sample())

    assert history.last_error() is None


def test_expected_skips_are_not_errors():
    history._last_error = None

    history.record_scan({"error": "bad"})
    history.record_scan(sample(host="127.0.0.1", ip_type="Loopback IP"))

    assert history.last_error() is None


def test_diagnose_ok_and_writes_nothing(db):
    info = history.diagnose()

    assert info["ok"] and info["error"] is None and info["rows"] == 0
    assert info["path"] == str(db)
    assert history.recent_scans() == []           # the test row was rolled back


def test_diagnose_reports_problems(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path))

    info = history.diagnose()

    assert not info["ok"] and "OperationalError" in info["error"]


def test_diagnose_when_disabled(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_HISTORY", "0")

    info = history.diagnose()

    assert info["enabled"] is False and info["ok"] is False and info["error"] is None


# ---------- save_scan explains why nothing was saved ----------

@pytest.mark.parametrize(
    "result, env, expected",
    [
        ({"error": "bad"}, {}, "could not be analyzed"),
        (None, {}, "could not be analyzed"),
        (sample(host="127.0.0.1", ip_type="Loopback IP"), {}, "never saved"),
        (sample(host="192.168.1.5", ip_type="Private IP"), {}, "never saved"),
        (sample(), {"PHISHGUARD_HISTORY": "0"}, "turned off"),
    ],
)
def test_save_scan_gives_a_reason(monkeypatch, result, env, expected):
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    row_id, reason = history.save_scan(result)

    assert row_id is None and expected in reason


def test_save_scan_success_has_no_reason():
    row_id, reason = history.save_scan(sample())

    assert row_id and reason is None


def test_save_scan_reports_database_problem(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path))

    row_id, reason = history.save_scan(sample())

    assert row_id is None and "could not be written" in reason


def test_diagnose_shows_env_overrides_and_leaves_no_test_row(db, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_HISTORY", "1")

    info = history.diagnose()

    assert info["ok"] and info["PHISHGUARD_HISTORY"] == "1" and info["PHISHGUARD_DB"] == str(db)
    assert history.recent_scans() == []
