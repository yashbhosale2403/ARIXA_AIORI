"""
pipeline.py - ties everything together.

    collect (hash + read-only copy)  ->  parse  ->  normalise to UTC  ->  store  ->  detect

This is the order NIST SP 800-86 describes: Collection -> Examination -> Analysis.
"""
import json
import os
import re
import shutil
import stat
import time
from pathlib import Path

import config
from src import database, detect, evidence, normalize, parsers

# Files we treat as logs when given a folder: text logs, journald / Windows JSON exports,
# Windows XML exports and binary .evtx files.
LOG_SUFFIXES = {".log", ".txt", "", ".json", ".jsonl", ".ndjson", ".xml", ".evtx"}


def is_log_name(name: str) -> bool:
    """auth.log, auth.log.1 and auth.log.2.gz (logrotate's names) all count; notes.tar.gz does not."""
    return Path(normalize.strip_rotation(name)).suffix.lower() in LOG_SUFFIXES


def find_log_files(paths) -> list[Path]:
    """Expand files and folders into a sorted list of log files."""
    files = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files += [f for f in sorted(p.rglob("*"))
                      if f.is_file() and is_log_name(f.name)]
        elif p.is_file():
            files.append(p)
        else:
            print(f"  ! not found, skipped: {p}")
    return files


def write_gaps_file(conn) -> None:
    """Export every parsing gap to output/parsing_gaps.jsonl (one JSON object per line)."""
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(config.GAPS_PATH, "w", encoding="utf-8") as f:
        for g in database.get_gaps(conn):
            f.write(json.dumps(g) + "\n")


def save_timing(seconds: float, files: int, events: int) -> None:
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    config.TIMING_PATH.write_text(json.dumps({
        "tool_seconds": round(seconds, 3), "files": files, "events": events,
        "manual_baseline_minutes": config.MANUAL_BASELINE_MINUTES,
        "measured_utc": evidence.now_utc_iso(),
    }, indent=2), encoding="utf-8")


def load_source_settings() -> dict:
    """{source label: the time zone, skew, year and host it was parsed with, and its evidence copy}."""
    if not config.SOURCE_SETTINGS_PATH.exists():
        return {}
    try:
        return json.loads(config.SOURCE_SETTINGS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _remember_settings(source: str, entry: dict, settings: dict, host: str) -> None:
    saved = load_source_settings()
    saved[source] = {"evidence_file": entry["evidence_file"], "timezone": settings["timezone"],
                     "skew_seconds": settings.get("skew_seconds", 0) or 0, "year": settings.get("year"),
                     "host": host, "matched_key": settings.get("matched_key")}
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    config.SOURCE_SETTINGS_PATH.write_text(json.dumps(saved, indent=2), encoding="utf-8")


def reparse_source(source: str, skew_seconds: int, reason: str = "") -> dict:
    """
    Re-read one source with a new clock-skew correction (the clock check's Apply button).
    The read-only evidence copy is parsed again after its SHA-256 is checked against the
    manifest; the change is recorded in the chain of custody, then all rules run again.
    """
    saved = load_source_settings()
    if source not in saved:
        raise KeyError(f"{source} is not in the current timeline")
    s = saved[source]
    if s.get("live"):
        return _reparse_live(source, s, skew_seconds, reason)
    entry = next((e for e in evidence.load_manifest() if e["evidence_file"] == s["evidence_file"]), None)
    if entry is None:
        raise KeyError(f"no evidence copy recorded for {source}")
    copy = evidence.evidence_path(entry)
    if evidence.sha256_file(copy) != entry["sha256"]:
        evidence.log_custody("EVIDENCE_COPY_MISMATCH", {"source": source, "evidence_file": entry["evidence_file"]})
        raise ValueError(f"the evidence copy of {source} no longer matches its SHA-256; not re-parsed")

    old = s.get("skew_seconds", 0) or 0
    settings = {"timezone": s["timezone"], "skew_seconds": int(skew_seconds), "year": s.get("year"),
                "matched_key": s.get("matched_key")}
    gaps, notes = [], {f"clock skew changed from {old:+} s to {int(skew_seconds):+} s by the analyst"
                       + (f" ({reason})" if reason else "")}
    if s.get("host"):
        notes.add(parsers.HOST_NOTE + s["host"])
    conn = database.connect()
    events = parsers.parse_stream(copy, source, settings, gaps, notes)
    count = database.replace_source(conn, source, events, gaps, notes)
    _remember_settings(source, entry, settings, s.get("host") or "")
    detections = detect.run_detections(conn)
    write_gaps_file(conn)
    if config.AI_SUMMARY_PATH.exists():
        config.AI_SUMMARY_PATH.unlink()          # the timeline changed, so an old AI narrative is stale
    evidence.log_custody("SKEW_APPLIED", {"source": source, "sha256": entry["sha256"], "old_skew_seconds": old,
                                          "new_skew_seconds": int(skew_seconds), "reason": reason,
                                          "events": count, "detections": len(detections)})
    conn.close()
    return {"source": source, "events": count, "gaps": len(gaps), "detections": len(detections),
            "old_skew": old, "new_skew": int(skew_seconds)}


def _reparse_live(source: str, s: dict, skew_seconds: int, reason: str) -> dict:
    """reparse_source for a streamed source: every sealed segment is checked and read again."""
    from src import live
    live.seal_all()                              # the open segment becomes evidence first
    old = s.get("skew_seconds", 0) or 0
    live.set_skew(source, skew_seconds)          # later batches use the new correction too
    state = live._sources()[source]
    settings = live._settings_for_parse(state)
    gaps = []
    notes = {f"clock skew changed from {old:+} s to {int(skew_seconds):+} s by the analyst"
             + (f" ({reason})" if reason else ""), parsers.HOST_NOTE + state["host"]}
    conn = database.connect()
    with live.LOCK:                              # no live batch may land between delete and re-insert
        count = database.replace_source(conn, source, live.reparse_events(source, settings, gaps, notes),
                                        gaps, notes)
        live._remember(source, state)
    detections = detect.run_detections(conn)
    write_gaps_file(conn)
    if config.AI_SUMMARY_PATH.exists():
        config.AI_SUMMARY_PATH.unlink()
    hashes = {e["evidence_file"]: e["sha256"] for e in evidence.load_manifest()}
    evidence.log_custody("SKEW_APPLIED", {"source": source, "live": True,
                                          "segments": [hashes.get(n) for n in state["segments"]],
                                          "old_skew_seconds": old, "new_skew_seconds": int(skew_seconds),
                                          "reason": reason, "events": count, "detections": len(detections)})
    conn.close()
    return {"source": source, "events": count, "gaps": len(gaps), "detections": len(detections),
            "old_skew": old, "new_skew": int(skew_seconds)}


def reset_outputs() -> None:
    """Start a fresh timeline (evidence/ and the custody log are kept on purpose)."""
    from src import live
    # Hold the live worker's lock for the whole wipe: it holds the same lock while it ingests a
    # batch, so a batch can no longer land half-way through and survive the reset.
    with live.LOCK:
        live.reset()                                      # drop queued batches first
        # Empty the tables rather than deleting the file: on Windows the file cannot be
        # deleted while the dashboard has it open.
        conn = database.connect()
        database.clear_all(conn)
        conn.close()
        for path in (config.GAPS_PATH, config.AI_SUMMARY_PATH, config.SOURCE_SETTINGS_PATH,
                     config.OUTPUT_DIR / "alerts_sent.json"):         # alerts already announced
            if path.exists():
                path.unlink()


# Evidence copies are named "<first 12 hex of their SHA-256>_<label>" (evidence.collect).
_EVIDENCE_COPY = re.compile(r"^[0-9a-f]{12}_")


def delete_session() -> dict:
    """
    Wipe the current case: timeline, outputs, uploaded files and evidence copies.
    Never touches the analyst's original files or sample_logs/. The chain-of-custody
    log is kept (it is the audit trail) and records that the session was deleted.
    """
    from src import live
    removed = []
    # Same lock as the live worker (see reset_outputs): no live batch or segment seal can slip in
    # between clearing the timeline and removing the evidence it came from.
    with live.LOCK:
        live.reset()
        conn = database.connect()
        database.clear_all(conn)
        conn.close()
        for path in (config.GAPS_PATH, config.AI_SUMMARY_PATH, config.TIMING_PATH,
                     config.REPORT_MD_PATH, config.REPORT_PDF_PATH, config.SOURCE_SETTINGS_PATH):
            if path.exists():
                path.unlink()

        for entry in evidence.load_manifest():
            copy = evidence.evidence_path(entry)
            if copy.exists():
                os.chmod(copy, stat.S_IWRITE | stat.S_IREAD)   # copies are read-only by design
                copy.unlink()
                removed.append(entry["evidence_file"])
        # Copies an older, racy delete left behind without a manifest entry.
        if config.EVIDENCE_DIR.exists():
            for copy in config.EVIDENCE_DIR.iterdir():
                if copy.is_file() and _EVIDENCE_COPY.match(copy.name):
                    os.chmod(copy, stat.S_IWRITE | stat.S_IREAD)
                    copy.unlink()
                    removed.append(copy.name)
        if config.MANIFEST_PATH.exists():
            config.MANIFEST_PATH.unlink()
        shutil.rmtree(config.UPLOADS_DIR, ignore_errors=True)   # copies of files dropped in the dashboard
        evidence.log_custody("SESSION_DELETED", {"evidence_copies_removed": removed})
    return {"evidence_removed": len(removed)}


def ingest(paths, verbose=True, overrides=None, progress=None, per_file=None) -> dict:
    """
    Run the whole pipeline on files/folders. Returns a small summary dict.
    overrides - optional {"timezone": ..., "skew_seconds": ...} applied to every file.
    per_file  - optional {path: {"timezone": ..., "skew_seconds": ..., "host": ...}} for single files;
                wins over `overrides`. Used by the dashboard upload, where every dropped file can
                come from a different server (own time zone, own clock error, own host name).
    progress  - optional callback(stage, label, fraction 0..1) so the dashboard can show a loading
                bar. Time spent inside it is NOT counted in the measured triage time.
    """
    say = print if verbose else (lambda *a, **k: None)
    start = time.perf_counter()
    paused = 0.0

    def report(stage, label, fraction):
        nonlocal paused
        if progress:
            t = time.perf_counter()
            progress(stage, label, fraction)
            paused += time.perf_counter() - t

    files = find_log_files(paths)
    conn = database.connect()
    per_file = {Path(p).resolve(): dict(s) for p, s in (per_file or {}).items()}

    for i, path in enumerate(files):
        share = 0.8 / max(len(files), 1)          # files take 0-80% of the bar, analysis the rest
        # 1. Collection: hash and keep a read-only copy. We parse the COPY, not the original.
        report("hash", f"Hashing {path.name} (SHA-256) and sealing a read-only copy", i * share)
        entry = evidence.collect(path)
        report("parse", f"Parsing {path.name} and converting every timestamp to UTC", i * share + share / 2)
        settings = normalize.settings_for(path)
        chosen = {**(overrides or {}), **per_file.get(Path(path).resolve(), {})}
        host = (chosen.pop("host", None) or "").strip()
        if chosen:
            settings.update(chosen)
            settings["matched_key"] = "set by analyst at upload"
        source = entry["source_label"]

        # 2. Examination: parse each line and convert its time to UTC. Events stream straight
        #    into the database, so the size of a log is limited by disk, not memory.
        gaps, notes = [], set()
        if chosen:
            notes.add("time zone and clock skew chosen by the analyst at upload")
        if host:
            notes.add(parsers.HOST_NOTE + host)
        elif settings["matched_key"] is None:
            notes.add(f"source not listed in config.SOURCE_SETTINGS; used defaults "
                      f"(time zone {settings['timezone']}, no skew)")
        events = parsers.parse_stream(evidence.evidence_path(entry), source, settings, gaps, notes)
        count = database.replace_source(conn, source, events, gaps, notes)
        _remember_settings(source, entry, settings, host)
        say(f"  + {source:45s} sha256={entry['sha256'][:16]}...  "
            f"{count:3d} events, {len(gaps)} gaps")

    # 3. Analysis: run the detection rules over the whole timeline.
    report("detect", "Running 9 detection rules and mapping MITRE ATT&CK", 0.85)
    detections = detect.run_detections(conn)
    write_gaps_file(conn)
    if config.AI_SUMMARY_PATH.exists():
        config.AI_SUMMARY_PATH.unlink()          # the timeline changed, so an old AI narrative is stale
    report("custody", "Recording the chain of custody", 0.95)

    elapsed = time.perf_counter() - start - paused
    stats = database.stats(conn)
    save_timing(elapsed, len(files), stats["events"])
    evidence.log_custody("TIMELINE_BUILT", {"files": [evidence.source_label(f) for f in files],
                                            "events": stats["events"],
                                            "detections": len(detections),
                                            "gaps": stats["gaps"],
                                            "seconds": round(elapsed, 3)})
    conn.close()
    stats["seconds"] = elapsed
    stats["files"] = len(files)
    return stats
