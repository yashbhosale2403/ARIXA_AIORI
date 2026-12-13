"""
Tests for live streaming (src/live.py).   Run with:   python -m pytest -q
Three servers in three time zones send lines as an agent would; db01's clock is 3 minutes slow.
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import clockcheck, database, detect, evidence, live, pipeline, validate  # noqa: E402

YEAR = datetime.now(timezone.utc).year
WEB = {"timezone": "Europe/London", "skew_seconds": 0, "host": "web01"}
BASTION = {"timezone": "Asia/Kolkata", "skew_seconds": 0, "host": "bastion"}
DB = {"timezone": "America/New_York", "skew_seconds": 0, "host": "db01"}
ATTACKER = "203.0.113.66"


@pytest.fixture()
def case(tmp_path):
    saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
    validate._point_config_at(tmp_path / "case")
    yield tmp_path
    live.reset()
    for name, value in saved.items():
        setattr(config, name, value)


def _web():
    lines = [f'{ATTACKER} - - [11/Dec/{YEAR}:07:59:{i:02d} +0000] "GET /admin{i}.php.bak HTTP/1.1" 404 153 "-" "scanner"'
             for i in range(20)]
    lines.append(f'{ATTACKER} - - [11/Dec/{YEAR}:08:02:00 +0000] "GET /uploads/cmd.php?cmd=whoami HTTP/1.1" 200 12 "-" "curl/8"')
    return lines


def _bastion():
    # 13:32:xx in Kolkata = 08:02:xx UTC
    lines = [f"Dec 11 13:32:{10 + i:02d} bastion sshd[{100 + i}]: Failed password for deploy from {ATTACKER} port {40000 + i} ssh2"
             for i in range(6)]
    lines.append(f"Dec 11 13:32:40 bastion sshd[120]: Accepted password for deploy from {ATTACKER} port 40100 ssh2")
    return lines


def _db():
    # Really 08:03:30 UTC = 03:03:30 New York, but this clock is 180 s slow, so it writes 03:00:30.
    return ["Dec 11 02:58:00 db01 chronyd[61]: System clock wrong by 180.000412 seconds (ignored)",
            "Dec 11 03:00:30 db01 sshd[300]: Accepted password for deploy from 10.20.0.11 port 51000 ssh2",
            "Dec 11 03:00:50 db01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/local/bin/mysqldump --all-databases"]


def _send(source, lines, settings):
    s = live.check_settings(source, settings["timezone"], settings["skew_seconds"], settings["host"])
    return live.receive(source, ("\n".join(lines) + "\n").encode(), s)


def _db_lateral(conn):
    return [d for d in database.get_detections(conn) if d["rule"] == "R6-lateral-movement" and "db01" in d["description"]]


def test_live_stream_is_parsed_sealed_and_clock_fixed(case):
    assert _send("web01/access.log", _web(), WEB) == 21
    _send("bastion/auth.log", _bastion(), BASTION)
    _send("db01/auth.log", _db(), DB)
    conn = database.connect()
    assert live.process_once(conn) == 31
    detect.run_detections(conn)
    rules = {d["rule"] for d in database.get_detections(conn)}
    assert {"R1-brute-force", "R2-successful-brute-force"} <= rules
    assert any(r.startswith("R5-") for r in rules)
    assert not _db_lateral(conn)                  # with the slow clock the db01 login looks too early

    # Times are stored in UTC: the bastion login written 13:32:40 in Kolkata is 08:02:40 UTC.
    row = conn.execute("SELECT timestamp_utc FROM timeline_events WHERE source_file='bastion/auth.log' "
                       "AND raw_log LIKE '%Accepted%'").fetchone()
    assert row[0] == f"{YEAR}-12-11T08:02:40Z"

    # The clock check reads chronyd's line and suggests +180 s for db01.
    found = {f["source"]: f for f in clockcheck.check(conn, pipeline.load_source_settings())}
    assert found["db01/auth.log"]["suggested_skew"] == 180
    assert found["db01/auth.log"]["confidence"] == "high"      # check-only: the whole file has the error
    conn.close()

    result = pipeline.reparse_source("db01/auth.log", 180, "test")
    assert result["new_skew"] == 180 and result["events"] == 3
    conn = database.connect()
    assert _db_lateral(conn)                      # after the fix, the pivot to db01 is visible
    row = conn.execute("SELECT timestamp_utc FROM timeline_events WHERE source_file='db01/auth.log' "
                       "AND raw_log LIKE '%Accepted%'").fetchone()
    assert row[0] == f"{YEAR}-12-11T08:03:30Z"

    # Later lines from db01 use the new correction too.
    _send("db01/auth.log", ["Dec 11 03:01:00 db01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; "
                            "COMMAND=/bin/cat /etc/shadow"], DB)
    live.process_once(conn)
    row = conn.execute("SELECT timestamp_utc FROM timeline_events WHERE raw_log LIKE '%shadow%'").fetchone()
    assert row[0] == f"{YEAR}-12-11T08:04:00Z"
    conn.close()

    # Every segment is real evidence: in the manifest, read-only, its hash intact.
    assert live.seal_all() >= 1
    checks = evidence.verify(log=False)
    assert checks and all(c["status"] == "OK" for c in checks)
    assert any(e["source_label"].startswith("live__db01__auth.log") for e in evidence.load_manifest())
    actions = {e["action"] for e in evidence.custody_entries()}
    assert {"LIVE_SOURCE_CONNECTED", "FILE_INGESTED", "SKEW_APPLIED"} <= actions
    assert evidence.verify_custody()["status"] == "OK"


def test_live_rejects_bad_input(case):
    for bad in ("../../etc/passwd", "../x", "db01/..", ".hidden/auth.log", "db01/auth log"):
        with pytest.raises(ValueError):
            live.check_settings(bad, "UTC", 0, "x")
    with pytest.raises(ValueError):
        live.check_settings("db01/auth.log", "Mars/Olympus", 0, "db01")
    with pytest.raises(ValueError):
        live.receive("db01/auth.log", b"x" * (live.MAX_BATCH_BYTES + 1), {"timezone": "UTC", "skew_seconds": 0,
                                                                         "host": "db01"})


def test_partial_batch_gets_a_newline_and_gaps_are_kept(case):
    _send("db01/auth.log", ["this is not a log line"], DB)
    conn = database.connect()
    live.process_once(conn)
    assert len(database.get_gaps(conn)) == 1
    conn.close()


def test_sudo_without_a_terminal_is_parsed():
    """sudo leaves out TTY= when it runs without a terminal (a command passed over ssh)."""
    from src import parsers
    for line in ("Dec 11 00:49:27 db01 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
                 "Dec 11 00:49:27 db01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
                 "Dec 11 00:49:27 db01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; ENV=A=1 ; COMMAND=/usr/bin/cat /etc/shadow"):
        event, reason = parsers.parse_line(line, "db01/auth.log", {"timezone": "UTC", "skew_seconds": 0, "year": 2026}, set())
        assert reason is None and event["username"] == "deploy"
        assert "sudo" in event["event_summary"].lower() and "/etc/shadow" in event["event_summary"]


def test_delete_session_cannot_interleave_with_a_live_batch(case):
    """A reset while agents stream must not leave behind events from a batch the worker was mid-way
    through (they used to land right after the wipe, with no evidence file behind them)."""
    import threading
    import time as _time
    holding, release = threading.Event(), threading.Event()
    landed = []

    def worker_mid_batch():
        wconn = database.connect()            # SQLite connections stay in their own thread
        with live.LOCK:                       # the worker holds this lock while it ingests a batch
            holding.set()
            release.wait(5)
            _send("web01/access.log", _web(), WEB)
            landed.append(live.process_once(wconn))   # the batch lands while the lock is still held
        wconn.close()

    w = threading.Thread(target=worker_mid_batch)
    w.start()
    holding.wait(5)
    done = threading.Event()
    d = threading.Thread(target=lambda: (pipeline.delete_session(), done.set()))
    d.start()
    _time.sleep(0.3)
    assert not done.is_set(), "delete_session must wait for the live worker's lock"
    release.set()
    w.join(5)
    d.join(5)
    assert done.is_set()
    assert landed and landed[0] > 0, "the in-flight batch really was ingested before the wipe"
    conn = database.connect()
    assert conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0] == 0
    conn.close()
    assert evidence.load_manifest() == []


def test_delete_session_sweeps_evidence_copies_missing_from_the_manifest(case):
    import os
    import stat as _stat
    config.EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    orphan = config.EVIDENCE_DIR / "0123456789ab_live__web01__access.log__seg00524.log"
    orphan.write_text("x\n", encoding="utf-8")
    os.chmod(orphan, _stat.S_IREAD)                       # evidence copies are read-only
    keep = config.EVIDENCE_DIR / "notes.txt"              # not an evidence copy: left alone
    keep.write_text("keep\n", encoding="utf-8")
    result = pipeline.delete_session()
    assert not orphan.exists()
    assert keep.exists()
    assert config.CUSTODY_LOG_PATH.exists()               # the audit trail is always kept
    assert result["evidence_removed"] == 1
