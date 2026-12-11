"""
Tests for the benchmark (src/bench.py) and for R6 on a busy server.   Run with:   python -m pytest -q
"""
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from itertools import count
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import bench, detect, validate  # noqa: E402

T0 = datetime(2026, 10, 9, 8, 0, tzinfo=timezone.utc)
_ids = count(1)


def _event(minutes, **kw):
    dt = T0 + timedelta(minutes=minutes)
    return {"id": next(_ids), "dt": dt, "timestamp_utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"), **kw}


def _shell(minutes, ip="203.0.113.77"):
    return _event(minutes, kind="http", attack="webshell", status=200, source_ip=ip, host="web01",
                  source_file="web01_access.log")


def _login(minutes, user, ip):
    return _event(minutes, kind="auth_success", username=user, source_ip=ip, host="db01",
                  source_file="db01_auth.log")


def test_r6_skips_routine_logins_but_keeps_new_and_attacker_ones():
    events = [_login(0, "alice", "10.0.0.21"),             # alice's usual machine, seen long before
              _login(5, "backupsvc", "10.0.0.40"),
              _shell(60),
              _login(62, "alice", "10.0.0.21"),            # routine: not flagged
              _login(63, "backupsvc", "10.0.0.40"),        # routine: not flagged
              _login(64, "dbadmin", "10.0.0.15"),          # new account/address pair: flagged
              _login(65, "alice", "203.0.113.77"),         # from the web-shell attacker: flagged
              _login(90, "eve", "10.0.0.99")]              # new, but 30 min later: outside the window
    found, logins = detect.rule_lateral_movement(events)
    assert [(d["username"], d["source_ip"]) for d in found] == [("dbadmin", "10.0.0.15"),
                                                                ("alice", "203.0.113.77")]
    assert "first time 'dbadmin' logged in from 10.0.0.15" in found[0]["description"]
    assert "attacker's own address" in found[1]["description"]
    assert len(logins) == 2


def test_r6_with_no_login_history_still_flags():
    found, _ = detect.rule_lateral_movement([_shell(0), _login(3, "dbadmin", "10.0.0.15")])
    assert len(found) == 1


def test_synthetic_logs_have_the_planted_attack(tmp_path):
    out = bench.write_logs(4000, tmp_path)
    auth, web = (p.read_text(encoding="utf-8") for p in out["files"])
    assert len(auth.splitlines()) + len(web.splitlines()) == 4000 + 10 + 14   # noise + attack lines
    assert auth.count(f"Failed password for root from {bench.ATTACKER}") == 2
    assert "COMMAND=/usr/bin/cat /etc/shadow" in auth and "up.php?cmd=id" in web
    assert bench.write_logs(4000, tmp_path / "again")["bytes"] == out["bytes"]   # same seed, same logs


@pytest.fixture()
def restore_config():
    saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
    yield
    for name, value in saved.items():
        setattr(config, name, value)


def test_small_benchmark_run_finds_the_attack(tmp_path, restore_config):
    r = bench.run_one(6000, tmp_path)
    assert r["events"] == 6000 + 24 and r["gaps"] == 0
    assert r["attack_found"], r["rules_found"]
    assert r["false_alarms"] == []
    assert set(r["stages"]) == {"hash_and_copy", "parse_utc_store", "detect", "custody", "report"}
    assert r["seconds"] > 0 and r["lines_per_second"] > 0


def test_chart_is_valid_svg():
    runs = [{"lines": n, "input_mb": n / 9000, "seconds": n / 20000, "lines_per_second": 20000 + n % 7,
             "peak_memory_mb": 80.0, "attack_found": True} for n in (10_000, 100_000, 1_000_000)]
    svg = bench.svg_chart({"runs": runs, "machine": {"python": "3.12", "system": "Linux", "cpus": 8}})
    root = ET.fromstring(svg)
    bars = [el for el in root.iter("{http://www.w3.org/2000/svg}path") if el.get("class") == "bar"]
    assert len(bars) == 6
    assert "1M lines" in svg and "found" in svg
    assert bench.sizes_for(1_000_000) == [10_000, 100_000, 1_000_000]
    assert bench.sizes_for(500) == [500] and bench.sizes_for(20_000) == [2_000, 20_000]
