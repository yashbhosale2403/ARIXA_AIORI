"""
validate.py - proves the tool works, with numbers.

  run()               re-runs the three built-in scenarios in a THROWAWAY case (temporary
                      folders; your real evidence and timeline are never touched) and
                      compares what was found with what should be found.
  clock_comparison()  shows scenario 3 three ways - raw local time, UTC without the clock
                      fix, UTC with the clock fix - to prove why time normalisation matters.
  clock_proof()       (part of run) analyses scenario 3 with db01's skew REMOVED and checks
                      that the clock check finds the 180 s on its own from the logs.

Run from the command line:   python run.py validate
The dashboard calls:         python -m src.validate --json   (a separate process)
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

import config
from src import evidence, normalize, parsers

# What each built-in scenario SHOULD produce (see sample_logs/README.md).
EXPECTED = {
    "scenario1_ssh_bruteforce": {
        "title": "SSH brute force",
        "rules": ["R1-brute-force", "R2-successful-brute-force", "R7-privilege-escalation",
                  "R8-T1003.008", "R8-T1136.001"],
        "events": 33, "gaps": 2,
    },
    "scenario2_web_exploit": {
        "title": "Web app exploit",
        "rules": ["R3-web-scan", "R4-scan-then-exploit", "R5-sqli", "R5-lfi", "R5-webshell"],
        "events": 26, "gaps": 2,
    },
    "scenario3_multi_timezone": {
        "title": "Multi-time-zone breach",
        "rules": ["R3-web-scan", "R4-scan-then-exploit", "R5-webshell", "R6-lateral-movement",
                  "R7-privilege-escalation", "R8-T1005"],
        "events": 28, "gaps": 1,
    },
}

RULE_NAMES = {
    "R1-brute-force": "Brute force", "R2-successful-brute-force": "Successful brute force",
    "R3-web-scan": "Web scan", "R4-scan-then-exploit": "Scan then exploit",
    "R5-sqli": "SQL injection", "R5-lfi": "Path traversal", "R5-webshell": "Web shell",
    "R5-cmdi": "Command injection", "R5-xss": "Cross-site scripting", "R5-log4shell": "Log4Shell",
    "R6-lateral-movement": "Lateral movement", "R7-privilege-escalation": "Privilege use",
    "R8-T1003.008": "Read /etc/shadow", "R8-T1136.001": "Account created", "R8-T1005": "Database dumped",
    "R8-T1098.004": "SSH key added", "R8-T1053.003": "Cron changed", "R8-T1548.001": "SUID bit set",
    "R8-T1098": "Added to admin group", "R8-T1003.002": "SAM hive saved", "R8-T1003.001": "LSASS dumped",
    "R8-T1490": "Backups deleted", "R8-T1053.005": "Scheduled task", "R8-T1059.001": "Encoded PowerShell",
    "R8-T1070.001": "Log cleared",
    "R9-distributed-brute-force": "Distributed brute force",
}

CLOCK_PROOF = {"scenario": "scenario3_multi_timezone", "file": "db01_auth.log", "true_skew": 180}

PATH_SETTINGS = ("EVIDENCE_DIR", "OUTPUT_DIR", "MANIFEST_PATH", "CUSTODY_LOG_PATH", "DB_PATH",
                 "GAPS_PATH", "TIMING_PATH", "AI_SUMMARY_PATH", "REPORT_MD_PATH", "REPORT_PDF_PATH",
                 "REPORT_HTML_PATH",
                 "UPLOADS_DIR", "SOURCE_SETTINGS_PATH")


def _point_config_at(folder: Path) -> None:
    """Send every file the pipeline writes into `folder` (a throwaway case)."""
    config.EVIDENCE_DIR = folder / "evidence"
    config.OUTPUT_DIR = folder / "output"
    config.UPLOADS_DIR = folder / "uploads"
    config.MANIFEST_PATH = config.EVIDENCE_DIR / "manifest.json"
    config.CUSTODY_LOG_PATH = config.EVIDENCE_DIR / "chain_of_custody.log"
    config.DB_PATH = config.OUTPUT_DIR / "timeline.db"
    config.GAPS_PATH = config.OUTPUT_DIR / "parsing_gaps.jsonl"
    config.TIMING_PATH = config.OUTPUT_DIR / "triage_times.json"
    config.AI_SUMMARY_PATH = config.OUTPUT_DIR / "ai_summary.json"
    config.SOURCE_SETTINGS_PATH = config.OUTPUT_DIR / "source_settings.json"
    config.REPORT_MD_PATH = config.OUTPUT_DIR / "incident_report.md"
    config.REPORT_PDF_PATH = config.OUTPUT_DIR / "incident_report.pdf"
    config.REPORT_HTML_PATH = config.OUTPUT_DIR / "incident_report.html"


def _remove(folder: Path) -> None:
    """Delete the throwaway case (evidence copies are read-only, so unlock them first)."""
    for path in folder.rglob("*"):
        if path.is_file():
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    shutil.rmtree(folder, ignore_errors=True)


def run() -> dict:
    """Run every built-in scenario on its own and score it."""
    from src import database, pipeline          # imported here so the config redirect applies

    saved = {name: getattr(config, name) for name in PATH_SETTINGS}
    work = Path(tempfile.mkdtemp(prefix="ft_validate_"))
    results = []
    try:
        for folder, exp in EXPECTED.items():
            scenario_dir = config.SAMPLE_LOGS_DIR / folder
            if not scenario_dir.is_dir():
                continue
            _point_config_at(work / folder)
            start = time.perf_counter()
            stats = pipeline.ingest([scenario_dir], verbose=False)
            seconds = time.perf_counter() - start

            conn = database.connect()
            found = sorted({d["rule"] for d in database.get_detections(conn)})
            conn.close()
            integrity = evidence.verify(log=False)
            missing = [r for r in exp["rules"] if r not in found]
            extra = [r for r in found if r not in exp["rules"]]
            baseline = config.MANUAL_BASELINE_MINUTES_PER_SCENARIO.get(folder)
            results.append({
                "scenario": folder, "title": exp["title"],
                "expected": exp["rules"], "found": found, "missing": missing, "unexpected": extra,
                "events": stats["events"], "events_expected": exp["events"],
                "gaps": stats["gaps"], "gaps_expected": exp["gaps"],
                "hashes_ok": sum(1 for r in integrity if r["status"] == "OK"), "hashes": len(integrity),
                "seconds": round(seconds, 3), "manual_minutes": baseline,
                "passed": not missing and not extra and stats["gaps"] == exp["gaps"]
                          and all(r["status"] == "OK" for r in integrity),
            })
        _point_config_at(work / "clock_proof")
        clock = clock_proof()
    finally:
        for name, value in saved.items():          # put the real paths back
            setattr(config, name, value)
        _remove(work)

    return {
        "scenarios": results,
        "clock_check": clock,
        "passed": sum(r["passed"] for r in results), "total": len(results),
        "alerts_expected": sum(len(r["expected"]) for r in results),
        "alerts_found": sum(len(r["expected"]) - len(r["missing"]) for r in results),
        "false_positives": sum(len(r["unexpected"]) for r in results),
        "tool_seconds": round(sum(r["seconds"] for r in results), 3),
        "manual_minutes": sum(r["manual_minutes"] or 0 for r in results),
        "rule_names": RULE_NAMES,
        "ran_utc": evidence.now_utc_iso(),
    }


_scorecard = {"key": None, "value": None}
_scorecard_lock = threading.Lock()
RESULT_MARK = "ARIXA_SCORECARD_JSON:"


def _fingerprint() -> tuple:
    """Changes when the engine code or the sample logs change (then the scorecard is re-run)."""
    files = [config.PROJECT_DIR / "config.py", *sorted((config.PROJECT_DIR / "src").glob("*.py"))]
    if config.SAMPLE_LOGS_DIR.is_dir():
        files += sorted(p for p in config.SAMPLE_LOGS_DIR.rglob("*") if p.is_file())
    return tuple((str(f), f.stat().st_mtime_ns, f.stat().st_size) for f in files if f.exists())


def run_isolated(timeout: int = 300) -> dict:
    """
    The scorecard for a long-running process such as the web server.

    run() points the case paths in `config` at throwaway folders while it works. Those paths are
    shared by every thread, so in the server a live-log batch, a custody line or a clock-check
    Apply that happened at the same moment would land in the throwaway case. Running it in its
    own Python process keeps this process's paths untouched. The result is cached until the
    engine code or the sample logs change.
    """
    key = _fingerprint()
    if _scorecard["key"] == key:
        return _scorecard["value"]
    with _scorecard_lock:
        if _scorecard["key"] == key:
            return _scorecard["value"]
        code = ("import json, sys; sys.path.insert(0, '.'); from src import validate; "
                f"r = validate.run(); print(); print({RESULT_MARK!r} + json.dumps(r))")
        proc = subprocess.run([sys.executable, "-c", code], cwd=str(config.PROJECT_DIR),
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        lines = [l for l in proc.stdout.splitlines() if l.startswith(RESULT_MARK)]
        if proc.returncode != 0 or not lines:
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["no output"]
            raise RuntimeError(f"validation run failed: {tail[0][:200]}")
        _scorecard.update(key=key, value=json.loads(lines[-1][len(RESULT_MARK):]))
        return _scorecard["value"]


def clock_proof() -> dict:
    """
    Blind test of the clock check: analyse scenario 3 as if nobody knew db01's clock was wrong
    (skew 0), let clockcheck find the error from the logs alone, apply it, and see whether the
    alerts that the wrong clock hid come back. Runs in whatever case config points at.
    """
    from src import clockcheck, database, pipeline

    folder = config.SAMPLE_LOGS_DIR / CLOCK_PROOF["scenario"]
    target = folder / CLOCK_PROOF["file"]
    if not target.exists():
        return {"passed": False, "text": "scenario 3 not found"}
    zone = normalize.settings_for(target)["timezone"]
    pipeline.ingest([folder], verbose=False, per_file={target: {"timezone": zone, "skew_seconds": 0}})
    conn = database.connect()
    before = {d["rule"] for d in database.get_detections(conn)}
    source = evidence.source_label(target)
    found = [f for f in clockcheck.check(conn, pipeline.load_source_settings()) if f["source"] == source]
    conn.close()
    if not found:
        return {"passed": False, "source": source, "true_skew": CLOCK_PROOF["true_skew"], "found_skew": None,
                "text": "the clock check found nothing"}
    best = found[0]
    pipeline.reparse_source(source, best["suggested_skew"], "validation: clock check, blind")
    conn = database.connect()
    after = {d["rule"] for d in database.get_detections(conn)}
    conn.close()
    restored = sorted(after - before)
    ok = abs(best["suggested_skew"] - CLOCK_PROOF["true_skew"]) <= clockcheck.TOLERANCE
    return {"passed": ok and set(EXPECTED[CLOCK_PROOF["scenario"]]["rules"]) <= after,
            "source": source, "true_skew": CLOCK_PROOF["true_skew"], "found_skew": best["suggested_skew"],
            "how": best["kind"], "confidence": best["confidence"], "evidence": best["evidence"][:1],
            "rules_restored": restored,
            "text": f"skew removed from {CLOCK_PROOF['file']}; the clock check found "
                    f"{best['suggested_skew']:+d} s (true {CLOCK_PROOF['true_skew']:+d} s) and applying it brought back "
                    + (", ".join(RULE_NAMES.get(r, r) for r in restored) or "nothing")}


# ---------------------------------------------------------------------------
# Before / after: why UTC + clock-skew correction matters
# ---------------------------------------------------------------------------
def _local_time(line: str, year: int):
    """The time exactly as written in the log, ignoring any zone or offset (a naive reading)."""
    m = parsers.ACCESS_RE.match(line)
    if m:
        day, mon, rest = m["time"].split(" ")[0].split("/")
        yy, hh, mm, ss = (int(x) for x in rest.split(":"))
        return datetime(yy, normalize.MONTHS[mon], int(day), hh, mm, ss)
    m = parsers.SYSLOG_RE.match(line)
    if m:
        hh, mm, ss = (int(x) for x in m["time"].split(":"))
        return datetime(year, normalize.MONTHS[m["month"]], int(m["day"]), hh, mm, ss)
    return None


def _describe(details: dict, event: dict, host: str) -> str:
    if details.get("attack") == "webshell":
        return f"Web shell command on {host}: {details.get('path', '')[:40]}"
    if details.get("kind") == "auth_success":
        return f"SSH login to {host} as {event['username']} from {event['source_ip']}"
    return f"{event['event_summary'][:60]} ({host})"


def _closest_login(rows: list, key: str):
    """The login on another host closest in time to a web shell, and the gap in seconds."""
    best = None
    for shell in (r for r in rows if r["kind"] == "webshell"):
        for login in (r for r in rows if r["kind"] == "auth_success" and r["host"] != shell["host"]):
            delta = (login[key] - shell[key]).total_seconds()
            hit = 0 <= delta <= config.LATERAL_WINDOW_SECONDS
            score = (not hit, abs(delta))                 # a real hit wins, then the nearest one
            if best is None or score < best[0]:
                best = (score, login, delta)
    return (best[1], best[2]) if best else (None, None)


def _lateral_verdict(rows: list, key: str) -> dict:
    """Would 'login on another server within 15 min after a web shell' (rule R6) fire on this clock?"""
    login, delta = _closest_login(rows, key)
    if login is None:
        return {"detected": False, "text": "not enough events"}
    if 0 <= delta <= config.LATERAL_WINDOW_SECONDS:
        return {"detected": True, "text": f"login {int(delta)} s AFTER the web shell - pivot detected"}
    span = abs(int(delta))
    when = f"{span // 3600} h {span % 3600 // 60} min" if span >= 3600 else f"{span // 60} min {span % 60} s"
    return {"detected": False,
            "text": f"login {when} {'BEFORE' if delta < 0 else 'after'} the web shell - pivot missed"}


def clock_comparison(scenario: str = "scenario3_multi_timezone") -> dict:
    """Key events of a scenario read three ways: raw local, UTC without skew fix, UTC with it."""
    folder = config.SAMPLE_LOGS_DIR / scenario
    rows, sources = [], []
    for path in sorted(folder.glob("*.log")):
        settings = normalize.settings_for(path)
        label = evidence.source_label(path)
        host = path.stem.split("_")[0]
        has_offset = "access" in path.stem
        zone_str = settings.get("timezone", "UTC")
        if has_offset:
            m_off = re.search(r"\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+([+-]\d{4})\]", path.read_text(encoding="utf-8", errors="replace")[:500])
            offset_val = m_off.group(1) if m_off else "+0100"
            zone_desc = f"offset written in each line ({offset_val} BST)" if offset_val == "+0100" else f"offset written in each line ({offset_val})"
            zone_str = zone_desc
        sources.append({
            "file": label, "host": host,
            "zone": zone_str,
            "skew": settings.get("skew_seconds", 0),
        })
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            fixed, _ = parsers.parse_line(line, label, settings, set())
            if not fixed:
                continue
            details = parsers.details_from_raw(fixed["log_format"], line)
            kind = "webshell" if details.get("attack") == "webshell" else details.get("kind")
            if kind not in ("webshell", "auth_success", "sudo"):
                continue
            no_skew, _ = parsers.parse_line(line, label, {**settings, "skew_seconds": 0}, set())
            utc_fixed = normalize.from_iso(fixed["timestamp_utc"]).replace(tzinfo=None)
            rows.append({
                "what": _describe(details, fixed, host), "host": host, "kind": kind,
                "user": fixed["username"],
                "local": _local_time(line, utc_fixed.year),
                "utc_raw": normalize.from_iso(no_skew["timestamp_utc"]).replace(tzinfo=None),
                "utc_fixed": utc_fixed,
            })

    # Mark the attack path (on the TRUE clock): web shells, the pivot login and that user's sudo.
    pivot, _ = _closest_login(rows, "utc_fixed")
    for r in rows:
        on_path = r["kind"] == "webshell" or (
            pivot is not None and r["host"] == pivot["host"] and r["user"] == pivot["user"])
        r["role"] = "attack" if on_path else "context"

    views = {}
    for key in ("local", "utc_raw", "utc_fixed"):
        ordered = sorted(rows, key=lambda r: r[key])
        views[key] = {
            "order": [{"time": r[key].strftime("%H:%M:%S"), "what": r["what"], "host": r["host"],
                       "kind": r["kind"], "role": r["role"]} for r in ordered],
            "verdict": _lateral_verdict(rows, key),
        }
    return {"scenario": scenario, "sources": sources, "views": views}


if __name__ == "__main__":
    if "--json" in sys.argv:
        from src import realworld
        print(json.dumps(run() | {"real_world": realworld.run()}))
