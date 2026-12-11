"""
clockcheck.py - find wrong server clocks from the logs themselves, so the skew is not a guess.

Two kinds of evidence, strongest first:

 1. Clock-sync lines. A server that corrects its own clock usually logs by how much:
      chronyd   "System clock wrong by 180.000412 seconds, adjustment started"
      chronyd   "System clock was stepped by 180.000412 seconds"
      ntpd      "time reset +180.000412 s"   /   "adjusting local clock by 180.000412s"
      ntpdate   "step time server 192.0.2.1 offset 180.000412 sec"
      Windows   Security 4616 "The system time was changed" (PreviousTime -> NewTime)
                Kernel-General 1 "The system time has changed" (OldTime -> NewTime)
    The number is the correction the server measured itself: +180 means its clock was 3 minutes
    SLOW, so 180 s must be ADDED to every time it wrote before that line (the same meaning as
    skew_seconds in config.py).

 2. The same record in two sources. When two logs hold copies of the same line (a server's auth.log
    and the central syslog copy, a journald export next to the text log, a load balancer and the
    web server logging the same request), both copies must have the same UTC time. The median gap
    between the copies is the clock or time-zone error between the two sources.

"An attack step cannot appear before the step that caused it" is deliberately NOT used: the order
of events is exactly what this check is there to establish, so using it would be circular.

Nothing is changed automatically. The analyst reads the evidence and presses Apply, which re-parses
the read-only evidence copy (pipeline.reparse_source) and records the change in the chain of custody.
"""
import gzip
import re
import statistics
from collections import defaultdict

from src import database, normalize, parsers

MIN_SECONDS = 1.0       # corrections smaller than this are normal NTP noise
TOLERANCE = 2.0         # applied skew within this many seconds of the evidence = consistent

# (pattern, tool, how the correction was made)
#   "step": the clock jumped at that line, so lines AFTER it are already right
#   "slew": the clock was sped up / slowed down from that line on, so lines just after it are partly off
#   "measure": checked only, not corrected (chronyd -Q), so lines before AND after it have the error
SYNC_PATTERNS = [
    # chronyd -Q (check only): measured, NOT corrected, so every line of the file has this error
    (re.compile(r"System clock wrong by (?P<n>[+-]?\d+(?:\.\d+)?) seconds \(ignored\)"), "chronyd", "measure"),
    (re.compile(r"System clock wrong by (?P<n>[+-]?\d+(?:\.\d+)?) seconds"), "chronyd", "slew"),
    (re.compile(r"System clock was stepped by (?P<n>[+-]?\d+(?:\.\d+)?) seconds"), "chronyd", "step"),
    (re.compile(r"\btime reset (?P<n>[+-]?\d+(?:\.\d+)?) ?s\b"), "ntpd", "step"),
    (re.compile(r"\badjusting local clock by (?P<n>[+-]?\d+(?:\.\d+)?) ?s\b"), "ntpd", "slew"),
    (re.compile(r"\b(?P<how>step|adjust) time server \S+ offset (?P<n>[+-]?\d+(?:\.\d+)?) sec"), "ntpdate", None),
]
SYNC_HINT = re.compile(r"clock|time reset|time server|<EventID>(?:4616|1)<|4616|Kernel-General")
SYNC_SQL_HINTS = ["%clock%", "%time reset%", "%time server%", "%<EventID>1<%", "%4616%", "%Kernel-General%"]
WINDOWS_TIME_CHANGE = {4616: ("PreviousTime", "NewTime"), 1: ("OldTime", "NewTime")}


# ---------------------------------------------------------------------------
# 1. Clock-sync lines
# ---------------------------------------------------------------------------
def sync_correction(text: str):
    """(seconds to add, tool, 'step'/'slew') if the line is a clock-sync message, else None."""
    for pattern, tool, how in SYNC_PATTERNS:
        m = pattern.search(text)
        if m:
            return float(m.group("n")), tool, how or ("step" if m.group("how") == "step" else "slew")
    return None


def _windows_time_change(raw: str):
    """A Windows 'system time changed' event -> (seconds to add, tool, 'step'), else None."""
    try:
        ev = parsers.read_windows(raw)
    except ValueError:
        return None
    if not ev or _int(ev.get("id")) not in WINDOWS_TIME_CHANGE:
        return None
    if _int(ev.get("id")) == 1 and "Kernel-General" not in (ev.get("provider") or ""):
        return None                                  # event ID 1 means something else in other providers
    old_key, new_key = WINDOWS_TIME_CHANGE[_int(ev["id"])]
    d = ev.get("data") or {}
    try:
        old, _ = normalize.iso_to_utc(d[old_key], "UTC")
        new, _ = normalize.iso_to_utc(d[new_key], "UTC")
    except (KeyError, ValueError, TypeError, IndexError):
        return None
    return (new - old).total_seconds(), f"Windows event {ev['id']}", "step"


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _sync_lines(conn):
    """{source: [{"utc", "id", "correction", "tool", "how", "raw"}]} for every clock-sync line stored."""
    found = defaultdict(list)
    # SQLite narrows millions of lines down to the few that could match SYNC_HINT (LIKE is a
    # case-insensitive superset of it); the exact patterns then run in Python on those few.
    for e in conn.execute("SELECT id, timestamp_utc, source_file, log_format, raw_log FROM timeline_events "
                          "WHERE " + " OR ".join(["raw_log LIKE ?"] * len(SYNC_SQL_HINTS)) +
                          " ORDER BY timestamp_utc, id", SYNC_SQL_HINTS):
        raw = e["raw_log"]
        if not SYNC_HINT.search(raw):
            continue
        hit = _windows_time_change(raw) if e["log_format"] == parsers.WINEVT else sync_correction(raw)
        if hit and abs(hit[0]) >= MIN_SECONDS:
            found[e["source_file"]].append({"utc": e["timestamp_utc"], "id": e["id"], "correction": hit[0],
                                            "tool": hit[1], "how": hit[2], "raw": raw})
    return found


def scan_bytes(data: bytes):
    """
    Look for a clock-sync line in a file BEFORE it is analysed (the dashboard uses this to pre-fill
    the skew of a dropped file). Returns {"correction", "tool", "how", "line"} for the first one, or None.
    """
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError):
            return None
    if data[:8] == parsers.EVTX_MAGIC:
        return None                       # binary .evtx: found after analysis instead
    for line in data.decode("utf-8", "replace").splitlines():
        if not SYNC_HINT.search(line):
            continue
        hit = _windows_time_change(line) if line.lstrip()[:1] in "<{" else sync_correction(line)
        if hit and abs(hit[0]) >= MIN_SECONDS:
            return {"correction": hit[0], "tool": hit[1], "how": hit[2], "line": line.strip()[:300]}
    return None


# ---------------------------------------------------------------------------
# 2. The same record in two sources
# ---------------------------------------------------------------------------
def fingerprint(log_format: str, raw: str):
    """What a line says, without its time: two copies of one record share it. None if unusable."""
    if log_format == parsers.ACCESS:
        m = parsers.ACCESS_RE.match(raw)
        return ("web", raw.replace(m.group("time"), "", 1)) if m else None
    if log_format == parsers.AUTH:
        m = parsers.SYSLOG_RE.match(raw) or parsers.ISO_SYSLOG_RE.match(raw)
        if m:
            g = m.groupdict()
            return ("sys", g["host"].split(".")[0].lower(), g["program"], g["message"].strip())
        rec = parsers._json_object(raw)
        j = parsers.read_journald(rec) if rec else None
        if j:
            return ("sys", str(j["host"] or "").split(".")[0].lower(), j["program"], j["message"].strip())
    return None


FAMILY = {parsers.ACCESS: "web", parsers.AUTH: "sys"}


def _shared_records(conn):
    """
    {(source_a, source_b): [seconds b is later than a, per shared record]}

    Only sources of the same kind can share records (two web logs, two syslogs), so nothing is
    read unless there are at least two of a kind. The matching runs in a temporary SQLite table
    (on disk, not in memory): a 64-bit hash of each fingerprint, its source and its time. So a
    timeline of millions of lines is checked in a few seconds and without holding it in memory.
    """
    by_family = defaultdict(list)
    for r in conn.execute("SELECT DISTINCT source_file, log_format FROM timeline_events"):
        if r["log_format"] in FAMILY:
            by_family[FAMILY[r["log_format"]]].append(r["source_file"])
    sources = sorted({s for group in by_family.values() if len(group) > 1 for s in group})
    if not sources:
        return {}

    def rows():
        marks = ",".join("?" * len(sources))
        for r in conn.execute(f"SELECT source_file, log_format, raw_log, timestamp_utc FROM timeline_events "
                              f"WHERE source_file IN ({marks})", sources):
            fp = fingerprint(r["log_format"], r["raw_log"])
            if fp:
                yield hash(fp), r["source_file"], r["timestamp_utc"]

    conn.execute("DROP TABLE IF EXISTS temp.clock_fp")
    conn.execute("CREATE TEMP TABLE clock_fp (h INTEGER, src TEXT, utc TEXT)")
    try:
        with conn:
            conn.executemany("INSERT INTO temp.clock_fp VALUES (?,?,?)", rows())
        pairs = defaultdict(list)
        group, current = [], None

        def flush():
            for i, (a, ta) in enumerate(group):          # sources are sorted, so a < b
                for b, tb in group[i + 1:]:
                    pairs[(a, b)].append((normalize.from_iso(tb) - normalize.from_iso(ta)).total_seconds())

        # A record that repeats within one source is ambiguous, so only once-per-source copies count.
        for h, src, utc in conn.execute("SELECT h, src, MIN(utc) FROM temp.clock_fp GROUP BY h, src "
                                        "HAVING COUNT(*) = 1 ORDER BY h, src"):
            if h != current:
                flush()
                group, current = [], h
            group.append((src, utc))
        flush()
        return pairs
    finally:
        conn.execute("DROP TABLE IF EXISTS temp.clock_fp")


def _looks_like_time_zone(seconds: float) -> bool:
    """Whole quarter-hours of an hour or more: a wrong time zone, not a drifting clock."""
    return abs(seconds) >= 1800 and min(abs(seconds) % 900, 900 - abs(seconds) % 900) <= 60


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------
def check(conn, settings: dict) -> list[dict]:
    """
    Every clock finding for the current timeline. `settings` is pipeline.load_source_settings():
    the skew each source was parsed with. Each finding says what to set the skew to and why.
    """
    findings = []
    events_per_source = {r["source_file"]: r["n"] for r in conn.execute(
        "SELECT source_file, COUNT(*) AS n FROM timeline_events GROUP BY source_file")}

    for source, lines in sorted(_sync_lines(conn).items()):
        applied = (settings.get(source) or {}).get("skew_seconds", 0) or 0
        first = min(lines, key=lambda x: (x["utc"], x["id"]))
        n = first["correction"]
        later = conn.execute("SELECT COUNT(*) FROM timeline_events WHERE source_file = ? AND "
                             "(timestamp_utc > ? OR (timestamp_utc = ? AND id > ?))",
                             (source, first["utc"], first["utc"], first["id"])).fetchone()[0]
        if first["how"] == "measure":
            why = (f"{first['tool']} checked this server's clock against a time server and found it "
                   f"{abs(n):.3f} s {'slow' if n > 0 else 'fast'} without correcting it, so {n:+.0f} s must "
                   f"be added to every time this server wrote.")
            later = 0
        else:
            why = (f"{first['tool']} on this server measured its own clock {abs(n):.3f} s "
                   f"{'slow' if n > 0 else 'fast'}, so {n:+.0f} s must be added to the times it wrote before "
                   f"that line.")
        if later:
            why += (f" {later} line(s) come after it and were written with the clock already "
                    f"{'stepped' if first['how'] == 'step' else 'being corrected'}: a skew for the whole "
                    f"file shifts them too far, so check them by hand.")
        findings.append(_finding(source, "sync", round(n), applied, "high" if not later else "medium",
                                 why, [x["raw"] for x in lines[:3]], after=later))

    for (a, b), deltas in sorted(_shared_records(conn).items()):
        if len(deltas) < 2:
            continue
        median = statistics.median(deltas)
        spread = statistics.median(abs(d - median) for d in deltas)
        confidence = ("high" if len(deltas) >= 5 and spread <= 2 else
                      "medium" if len(deltas) >= 3 and spread <= 10 else "low")
        # Correct the source with fewer events against the bigger one (usually the central copy).
        ref, fix = (a, b) if events_per_source.get(a, 0) >= events_per_source.get(b, 0) else (b, a)
        lag = median if fix == b else -median          # seconds `fix` is AHEAD of `ref`
        applied = (settings.get(fix) or {}).get("skew_seconds", 0) or 0
        why = (f"{len(deltas)} records appear in both {ref} and {fix}; the copies in {fix} are "
               f"{abs(lag):.0f} s {'later' if lag > 0 else 'earlier'} (median, spread +/-{spread:.0f} s).")
        if _looks_like_time_zone(lag):
            why += f" That is a whole {abs(lag) / 3600:g} h: check the time zone chosen for {fix}."
        findings.append(_finding(fix, "pair", round(applied - lag), applied, confidence, why, [],
                                 reference=ref, matches=len(deltas), spread=spread))
    return findings


def _finding(source, kind, suggested, applied, confidence, why, evidence, **extra) -> dict:
    status = "consistent" if abs(suggested - applied) <= TOLERANCE else "suggest"
    return {"source": source, "kind": kind, "suggested_skew": suggested, "applied_skew": applied,
            "status": status, "confidence": confidence, "explain": why, "evidence": evidence, **extra}


def summary_line(f: dict) -> str:
    """One line for the CLI and the report."""
    if f["status"] == "consistent":
        return (f"{f['source']}: skew {f['applied_skew']:+d} s matches the evidence "
                f"({f['kind']}, {f['confidence']} confidence)")
    return (f"{f['source']}: set skew to {f['suggested_skew']:+d} s (now {f['applied_skew']:+d} s; "
            f"{f['kind']}, {f['confidence']} confidence)")
