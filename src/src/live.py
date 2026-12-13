"""
live.py - logs that stream in while they are written (the live lab, or a real server's agent).

An agent sends the raw bytes of complete new lines, one source at a time ("db01/auth.log").
Each batch is

    queued (inbox file)  ->  parsed to UTC with the same parsers as files  ->  stored  ->  rules re-run

so alerts appear seconds after the line was written. The bytes are also appended to an open
segment, and every SEGMENT_SECONDS (or SEGMENT_LINES) that segment is sealed exactly like an
uploaded file: SHA-256, read-only copy in evidence/, manifest entry and custody record. A sealed
segment never changes again, so evidence verification, the case seal and re-parsing (clock check
"Apply") work on live sources too.

Batches are queued as files and claimed by an atomic rename, so the web app can take requests in
several processes while one background worker does the analysis.
"""
import json
import re
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import config
from src import database, detect, evidence, parsers

SEGMENT_SECONDS = 30          # seal the open segment after this long ...
SEGMENT_LINES = 5000          # ... or after this many lines, whichever comes first
DETECT_EVERY_SECONDS = 1.5    # re-run the rules at most this often while new events arrive
MAX_BATCH_BYTES = 2 * 1024 * 1024
SOURCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}/[A-Za-z0-9][A-Za-z0-9_.-]{0,59}$")   # host/logname


def live_dir() -> Path:
    return config.OUTPUT_DIR / "live"


def _safe(source: str) -> str:
    return source.replace("/", "__")


def check_settings(source: str, tz: str, skew, host: str) -> dict:
    """Validate what an agent sent; returns the settings to parse with. Raises ValueError."""
    if not SOURCE_RE.match(source or ""):
        raise ValueError("source must look like host/logname, e.g. db01/auth.log")
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"unknown time zone: {tz!r}")
    try:
        skew = int(float(skew or 0))
    except ValueError:
        raise ValueError("skew must be a number of seconds")
    host = (host or source.split("/")[0]).strip()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,59}$", host):
        raise ValueError("bad host name")
    return {"timezone": tz, "skew_seconds": skew, "host": host}


# ---------------------------------------------------------------------------
# 1. Receiving (called by the web endpoint; fast, no parsing)
# ---------------------------------------------------------------------------
_BEATS: dict = {}


def receive(source: str, data: bytes, settings: dict) -> int:
    """Queue one batch of complete lines. Returns the number of lines queued."""
    if len(data) > MAX_BATCH_BYTES:
        raise ValueError("batch too large")
    _BEATS[source] = {"time": time.time(), **settings}
    if not data:
        return 0                            # a heartbeat: the agent is alive, nothing new
    if not data.endswith(b"\n"):
        data += b"\n"                       # agents send whole lines; never glue two batches together
    inbox = live_dir() / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    meta = {"source": source, **settings, "received_utc": evidence.now_utc_iso(),
            "sha256": evidence.sha256_bytes(data)}
    name = f"{time.time_ns():020d}_{uuid.uuid4().hex[:8]}"
    tmp = inbox / f"{name}.part"
    tmp.write_bytes(json.dumps(meta).encode("utf-8") + b"\n" + data)
    tmp.replace(inbox / f"{name}.batch")    # appears complete or not at all
    return data.count(b"\n")


# ---------------------------------------------------------------------------
# 2. Processing (the worker)
# ---------------------------------------------------------------------------
def _sources() -> dict:
    """Live sources and their state: {source: {settings, segments, open_lines, opened, ...}}."""
    path = live_dir() / "sources.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_sources(state: dict) -> None:
    path = live_dir() / "sources.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp.replace(path)


def _settings_for_parse(s: dict) -> dict:
    return {"timezone": s["timezone"], "skew_seconds": s.get("skew_seconds", 0) or 0,
            "year": s.get("year") or datetime.now(timezone.utc).year,
            "matched_key": "reported by the live agent"}


def _remember(source: str, s: dict) -> None:
    """Keep pipeline's per-source settings in step (the clock check and reports read them)."""
    from src import pipeline
    saved = pipeline.load_source_settings()
    saved[source] = {"evidence_file": (s["segments"] or [None])[-1], "timezone": s["timezone"],
                     "skew_seconds": s.get("skew_seconds", 0) or 0, "year": s.get("year"),
                     "host": s["host"], "matched_key": "reported by the live agent",
                     "live": True, "segments": s["segments"]}
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    config.SOURCE_SETTINGS_PATH.write_text(json.dumps(saved, indent=2), encoding="utf-8")


def _parse_lines(source: str, lines: list, settings: dict, first_line_no: int, gaps: list, notes: set):
    for i, raw in enumerate(lines):
        line = raw.decode("utf-8", errors="replace").rstrip("\r")
        if not line.strip():
            continue
        event, reason = parsers.parse_line(line, source, settings, notes)
        if event:
            yield event
        else:
            gaps.append({"source_file": source, "line_number": first_line_no + i,
                         "reason": reason, "raw_line": line})


def _ingest_batch(conn, state: dict, path: Path) -> int:
    """Parse one claimed batch into the timeline and append it to its open segment."""
    head, _, data = path.read_bytes().partition(b"\n")
    meta = json.loads(head)
    source = meta["source"]
    if evidence.sha256_bytes(data) != meta["sha256"]:
        evidence.log_custody("LIVE_BATCH_REJECTED", {"source": source, "reason": "SHA-256 changed in the queue"})
        return 0
    s = state.get(source)
    if s is None:
        s = state[source] = {"timezone": meta["timezone"], "skew_seconds": meta["skew_seconds"],
                             "host": meta["host"], "year": datetime.now(timezone.utc).year,
                             "segments": [], "open_lines": 0, "opened": None,
                             "lines_total": 0, "first_utc": meta["received_utc"]}
        evidence.log_custody("LIVE_SOURCE_CONNECTED", {"source": source, "host": meta["host"],
                                                       "timezone": meta["timezone"],
                                                       "skew_seconds": meta["skew_seconds"]})
    lines = data.split(b"\n")[:-1]
    seg = live_dir() / "open" / f"{_safe(source)}.log"
    seg.parent.mkdir(parents=True, exist_ok=True)
    with open(seg, "ab") as f:
        f.write(data)
    if not s["opened"]:
        s["opened"] = time.time()
    first = s["lines_total"] + 1
    s["open_lines"] += len(lines)
    s["lines_total"] += len(lines)
    s["last_utc"] = meta["received_utc"]
    s["last_seen"] = time.time()

    gaps, notes = [], {f"live source: streamed by the ARIXA agent on {s['host']}; time zone "
                       f"{s['timezone']} and skew {s.get('skew_seconds', 0):+d} s as reported by the agent",
                       parsers.HOST_NOTE + s["host"]}
    count = database.append_source(conn, source, _parse_lines(source, lines, _settings_for_parse(s), first,
                                                              gaps, notes), gaps, notes)
    _rate(source).append((time.time(), len(lines)))
    return count


def seal(state: dict, source: str, force: bool = False) -> dict | None:
    """Seal the open segment of `source` into evidence if it is due (or `force`). Returns its entry."""
    s = state.get(source)
    seg = live_dir() / "open" / f"{_safe(source)}.log"
    if not s or not seg.exists() or seg.stat().st_size == 0:
        return None
    due = force or s["open_lines"] >= SEGMENT_LINES or time.time() - (s["opened"] or 0) >= SEGMENT_SECONDS
    if not due:
        return None
    n = len(s["segments"]) + 1
    sealed = live_dir() / "segments" / f"live__{_safe(source)}" / f"seg{n:05d}.log"
    sealed.parent.mkdir(parents=True, exist_ok=True)
    seg.replace(sealed)
    entry = evidence.collect(sealed)                     # hash, read-only copy, manifest, custody
    s["segments"].append(entry["evidence_file"])
    s["open_lines"], s["opened"] = 0, None
    _remember(source, s)
    return entry


def seal_all(force: bool = True) -> int:
    """Seal every open segment now (before a case export, a re-parse or stopping)."""
    with LOCK:
        state = _sources()
        n = sum(1 for src in list(state) if seal(state, src, force))
        _save_sources(state)
    return n


def segment_paths(source: str) -> list:
    """The sealed evidence copies of a live source, in order, each checked against the manifest."""
    s = _sources().get(source) or {}
    manifest = {e["evidence_file"]: e for e in evidence.load_manifest()}
    paths = []
    for name in s.get("segments", []):
        entry = manifest.get(name)
        if entry is None:
            raise KeyError(f"no manifest entry for live segment {name}")
        path = evidence.evidence_path(entry)
        if evidence.sha256_file(path) != entry["sha256"]:
            evidence.log_custody("EVIDENCE_COPY_MISMATCH", {"source": source, "evidence_file": name})
            raise ValueError(f"live segment {name} no longer matches its SHA-256; not re-parsed")
        paths.append(path)
    return paths


def set_skew(source: str, skew: int) -> None:
    """Later batches of this source use the new skew too (the clock check's Apply)."""
    with LOCK:
        state = _sources()
        if source in state:
            state[source]["skew_seconds"] = int(skew)
            _save_sources(state)


def reparse_events(source: str, settings: dict, gaps: list, notes: set):
    """Every event of a live source, read again from its sealed segments (call seal_all first)."""
    line_no = 0
    for path in segment_paths(source):
        lines = path.read_bytes().split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        yield from _parse_lines(source, lines, settings, line_no + 1, gaps, notes)
        line_no += len(lines)


# ---------------------------------------------------------------------------
# 3. The worker thread
# ---------------------------------------------------------------------------
LOCK = threading.RLock()
_RATES: dict = {}
_worker = None
_status = {"running": False, "batches": 0, "events": 0, "last_detect": None, "error": None}


def _rate(source: str) -> deque:
    return _RATES.setdefault(source, deque(maxlen=200))


def lines_per_second(source: str, window: float = 10.0) -> float:
    now = time.time()
    return round(sum(n for t, n in _rate(source) if now - t <= window) / window, 1)


def process_once(conn) -> int:
    """Claim and ingest every queued batch, seal what is due. Returns the new event count."""
    inbox = live_dir() / "inbox"
    if not inbox.exists():
        return 0
    new = 0
    with LOCK:
        state = _sources()
        for path in sorted(inbox.glob("*.batch")):
            work = path.with_suffix(".work")
            try:
                path.replace(work)                   # atomic claim: only one worker gets it
            except OSError:
                continue
            try:
                new += _ingest_batch(conn, state, work)
                _status["batches"] += 1
            finally:
                work.unlink(missing_ok=True)
        for source in list(state):
            if seal(state, source):
                pass
        if new or state:
            _save_sources(state)
            for source, s in state.items():
                if new:
                    _remember(source, s)
    return new


def _loop():
    from src import pipeline
    from src import alerts
    conn = database.connect()
    try:
        alerts.baseline(conn)                  # alerts already in the case were seen before live mode
    except Exception as exc:                   # noqa: BLE001 - never stop the worker over alerts
        _status["error"] = f"alerts: {type(exc).__name__}: {exc}"
    pending, last = False, 0.0
    while _status["running"]:
        try:
            n = process_once(conn)
            _status["events"] += n
            pending = pending or n > 0
            if pending and time.time() - last >= DETECT_EVERY_SECONDS:
                detect.run_detections(conn)
                alerts.notify_new(conn)        # Slack / Discord / webhook, sent in the background
                pipeline.write_gaps_file(conn)
                if config.AI_SUMMARY_PATH.exists():
                    config.AI_SUMMARY_PATH.unlink()  # the timeline changed: an old AI narrative is stale
                pending, last = False, time.time()
                _status["last_detect"] = evidence.now_utc_iso()
            _status["error"] = None
        except Exception as exc:                    # keep the worker alive; show the problem
            _status["error"] = f"{type(exc).__name__}: {exc}"
        time.sleep(0.4)
    conn.close()


def ensure_worker() -> None:
    """Start the background worker in this process if it is not running."""
    global _worker
    with LOCK:
        if _worker and _worker.is_alive():
            return
        _status["running"] = True
        _worker = threading.Thread(target=_loop, name="arixa-live", daemon=True)
        _worker.start()


def stop_worker() -> None:
    _status["running"] = False


def status() -> dict:
    """Live sources with their health, for the dashboard."""
    now = time.time()
    rows = []
    state = _sources()
    for source in sorted(set(state) | set(_BEATS)):
        s = state.get(source) or {**_BEATS[source], "lines_total": 0}
        seen = max(s.get("last_seen") or 0, (_BEATS.get(source) or {}).get("time") or 0)
        rows.append({"source": source, "host": s["host"], "timezone": s["timezone"],
                     "skew_seconds": s.get("skew_seconds", 0), "lines": s.get("lines_total", 0),
                     "segments": len(s.get("segments", [])), "open_lines": s.get("open_lines", 0),
                     "seconds_since_last": round(now - seen, 1) if seen else None,
                     "lines_per_second": lines_per_second(source)})
    return {"worker": {k: v for k, v in _status.items()}, "sources": rows}


def reset() -> None:
    """Forget live state (queued batches, open segments). Sealed evidence copies stay in evidence/."""
    import shutil
    with LOCK:
        d = live_dir()
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
        _RATES.clear()
        _BEATS.clear()


SYSLOG_TIME = re.compile(r"^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d:\d\d:\d\d)")
WEB_TIME = re.compile(r"\[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\]")
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep",
                                      "Oct", "Nov", "Dec"], 1)}


def as_written(raw: str, year: int) -> tuple:
    """(the time exactly as the server wrote it, as naive ISO text; the zone it showed or None)."""
    m = SYSLOG_TIME.match(raw)
    if m and m.group(1) in MONTHS:
        return f"{year}-{MONTHS[m.group(1)]:02d}-{int(m.group(2)):02d}T{m.group(3)}", None
    m = WEB_TIME.search(raw)
    if m and m.group(2) in MONTHS:
        return f"{m.group(3)}-{MONTHS[m.group(2)]:02d}-{m.group(1)}T{m.group(4)}", m.group(5)
    return None, None
