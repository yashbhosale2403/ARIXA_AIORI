"""
run.py - command-line entry point.

    python run.py ingest <file-or-folder> [more...]   hash, parse, normalise, store, detect
    python run.py verify                              re-check evidence hashes (OK / MISMATCH)
    python run.py report                              export the incident report
    python run.py demo                                fresh run on all three sample scenarios
    python run.py validate                            score the tool against the three scenarios
    python run.py clock [--apply SOURCE SECONDS]      check every server's clock from its own logs
    python run.py export                              Timesketch JSONL, plaso l2t CSV, STIX 2.1 IOCs
    python run.py bundle [--timestamp [--tsa URL]]    signed case ZIP (+ RFC 3161 time stamp if asked)
    python run.py verify-bundle ZIP [--key FINGERPRINT]  check a case ZIP offline
    python run.py bench [--lines 1000000]             speed + memory on synthetic logs of growing size
"""
import argparse
import sys

import config
from src import database, evidence, pipeline, report

# Make sure printing never crashes on a Windows console with an old code page.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def print_timing(seconds: float) -> None:
    manual = config.MANUAL_BASELINE_MINUTES * 60
    print(f"\n  Triage time: tool {seconds:.2f} s  vs  manual baseline ~{config.MANUAL_BASELINE_MINUTES} min"
          f"  (about {manual / max(seconds, 0.001):,.0f}x faster)")


def cmd_ingest(paths) -> None:
    print("Ingesting logs (hash -> read-only copy -> parse -> UTC -> store -> detect)...")
    s = pipeline.ingest(paths)
    print(f"\n  Timeline: {s['events']} events from {s['sources']} source(s), "
          f"{s['first']}  ->  {s['last']}")
    print(f"  Detections: {s['detections']}   Parsing gaps: {s['gaps']} "
          f"(see {config.GAPS_PATH.relative_to(config.PROJECT_DIR)})")
    print_timing(s["seconds"])


def cmd_verify() -> bool:
    print("Verifying evidence copies against the manifest...")
    results = evidence.verify()
    if not results:
        print("  No evidence collected yet. Run 'python run.py demo' or 'ingest' first.")
        return True
    for r in results:
        print(f"  [{r['status']:8s}] {r['evidence_file']}")
        if r["status"] != "OK":
            print(f"             expected {r['expected_sha256']}")
            print(f"             actual   {r['actual_sha256']}")
    ok = all(r["status"] == "OK" for r in results)
    print("  All evidence intact." if ok else "  WARNING: evidence does not match the manifest!")
    chain = evidence.verify_custody()
    if chain["status"] == "BROKEN":
        print(f"  WARNING: chain-of-custody log tampered at line {chain['line']}: {chain['reason']}")
        return False
    print(f"  Chain-of-custody log intact: {chain['sealed']} sealed entries"
          + (f" (+{chain['legacy']} older unsealed, covered by the first seal)" if chain["legacy"] else "") + ".")
    return ok


def cmd_report() -> None:
    print("Exporting incident report...")
    out = report.export()
    print(f"  Markdown: {out['markdown']}")
    print(f"  PDF:      {out['pdf'] or '(skipped - install fpdf2 for PDF output)'}")


def cmd_validate() -> bool:
    """Re-run the three scenarios in a throwaway case and score them (real data untouched)."""
    from src import validate
    print("Validating against the three synthetic scenarios (throwaway case)...\n")
    v = validate.run()
    for r in v["scenarios"]:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"  [{mark}] {r['title']:24s} alerts {len(r['expected']) - len(r['missing'])}/{len(r['expected'])}"
              f"  extra {len(r['unexpected'])}  gaps {r['gaps']}/{r['gaps_expected']}"
              f"  hashes {r['hashes_ok']}/{r['hashes']}  {r['seconds']:.2f} s vs ~{r['manual_minutes']} min manual")
        for rule in r["missing"]:
            print(f"           missing: {rule}")
        for rule in r["unexpected"]:
            print(f"           unexpected: {rule}")
    print(f"\n  {v['passed']}/{v['total']} scenarios passed, {v['alerts_found']}/{v['alerts_expected']} expected "
          f"alerts, {v['false_positives']} false positives.")
    print_timing(v["tool_seconds"])

    print("\nReal-world logs (public data from real servers, cross-checked independently):")
    from src import realworld
    rw = realworld.run()
    for d in rw["datasets"]:
        if d.get("missing"):
            print(f"  [SKIP] {d['title']}: {d['file']} not found (see real_logs/README.md)")
            continue
        ok = sum(c["ok"] for c in d["checks"])
        print(f"  [{'PASS' if d['passed'] else 'FAIL'}] {d['title']:34s} {d['lines']:,} lines, {d['alerts']} alerts, "
              f"{ok}/{len(d['checks'])} cross-checks, {d['seconds']:.2f} s")
        for c in d["checks"]:
            if not c["ok"]:
                print(f"           {c['name']}: expected {c['expected']}, tool {c['actual']}")

    c = v["clock_check"]
    print(f"\n  [{'PASS' if c['passed'] else 'FAIL'}] Clock check, blind: {c['text']}")

    print("\nWhy UTC + clock-skew correction matters (scenario 3):")
    from src.validate import clock_comparison
    views = clock_comparison()["views"]
    for key, label in (("local", "Raw local time  "), ("utc_raw", "UTC, no skew fix"),
                       ("utc_fixed", "UTC + skew fix  ")):
        verdict = views[key]["verdict"]
        print(f"  {label}: {'DETECTED' if verdict['detected'] else 'missed  '} - {verdict['text']}")
    return v["passed"] == v["total"] and c["passed"]


def cmd_clock(apply=None) -> None:
    """Show what the logs say about each server's clock; optionally apply a new skew to one source."""
    from src import clockcheck
    if apply:
        source, seconds = apply[0], int(float(apply[1]))
        r = pipeline.reparse_source(source, seconds, "set with run.py clock --apply")
        print(f"  {r['source']}: skew {r['old_skew']:+d} s -> {r['new_skew']:+d} s; {r['events']} events, "
              f"{r['detections']} detections now (recorded in the chain of custody)")
    conn = database.connect()
    findings = clockcheck.check(conn, pipeline.load_source_settings())
    conn.close()
    if not findings:
        print("  No clock evidence in these logs (no clock-sync lines, no records shared between sources).")
    for f in findings:
        print(f"  [{'OK' if f['status'] == 'consistent' else 'FIX'}] {clockcheck.summary_line(f)}")
        print(f"        {f['explain']}")
        for line in f["evidence"][:1]:
            print(f"        evidence: {line[:150]}")
        if f["status"] != "consistent":
            print(f"        apply:    python run.py clock --apply {f['source']} {f['suggested_skew']}")


def cmd_export() -> None:
    """Write the timeline for other tools into output/exports/."""
    from src import exports
    conn = database.connect()
    written = exports.write_all(conn, config.OUTPUT_DIR / "exports")
    conn.close()
    for name, path in written.items():
        print(f"  {name:28s} {path.stat().st_size / 1024:8.1f} KB  {path}")


def cmd_bundle(timestamp: bool, tsa_url, out) -> None:
    """Write the sealed case ZIP. The time stamp is opt-in: only the seal's SHA-256 is sent."""
    from datetime import datetime, timezone
    from pathlib import Path
    conn = database.connect()
    if timestamp:
        from src import seal
        print(f"  Asking {seal.tsa_url(tsa_url)} for a time stamp "
              "(sends only a SHA-256 hash)...")
    case = report.seal_case(conn, timestamp=timestamp, tsa_url=tsa_url)
    conn.close()
    path = Path(out) if out else config.OUTPUT_DIR / \
        f"forensic_case_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%MZ')}.zip"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(case["zip"])
    s = case["seal"]
    print(f"  Case ZIP  : {path}  ({len(case['zip']) / 1024:.0f} KB)")
    print(f"  SHA-256   : {case['zip_sha256']}")
    print(f"  Signed by : {s['signed_by'] or 'not signed'}")
    if s["timestamp"]:
        print(f"  Time stamp: {s['timestamp']['gen_time']} from {s['timestamp']['tsa'] or s['timestamp']['url']}")
    for w in s["warnings"]:
        print(f"  [!] {w}")
    print("  Check it any time (offline):  python run.py verify-bundle " + str(path))


def cmd_verify_bundle(path, key) -> bool:
    from pathlib import Path
    from src import seal
    result = seal.verify_bundle(Path(path).read_bytes(), trusted_fingerprint=key)
    for c in result["checks"]:
        mark = {True: "PASS", False: "FAIL", None: " -- "}[c["ok"]]
        print(f"  [{mark}] {c['name']}: {c['detail']}")
    print("\n  " + ("Case ZIP intact." if result["ok"] else "Case ZIP FAILED verification."))
    if result["ok"] and key is None and result["seal"] and result["seal"].get("public_key"):
        print("  Compare the key fingerprint with the one the analyst gave you, or pass --key.")
    return result["ok"]


def cmd_bench(lines: int) -> bool:
    from src import bench
    print(f"Benchmark: synthetic auth + nginx logs with one planted attack, sizes {', '.join(f'{n:,}' for n in bench.sizes_for(lines))}"
          " lines.\nEach size runs in its own process (hash, copy, parse, UTC, store, detect, report).\n")
    result = bench.run(lines)
    big = result["runs"][-1]
    print(f"\n  Largest run: {big['lines']:,} lines ({big['input_mb']} MB) in {big['seconds']} s, "
          f"peak memory {big['peak_memory_mb']} MB")
    print("  Stages (s): " + ", ".join(f"{k} {v}" for k, v in big["stages"].items()))
    print(f"  Planted attack: {'found' if big['attack_found'] else 'MISSED'} (rules {', '.join(big['rules_found'])}); "
          f"alerts on the background noise: {len(big['false_alarms'])}")
    for alarm in big["false_alarms"][:5]:
        print(f"    - {alarm}")
    print(f"\n  Wrote {config.OUTPUT_DIR / 'benchmark.json'} and {config.OUTPUT_DIR / 'benchmark.svg'}")
    return all(r["attack_found"] for r in result["runs"])


def cmd_demo() -> None:
    print("=== ARIXA Forensic Timeline - DEMO: three synthetic incident scenarios ===\n")
    pipeline.reset_outputs()
    folders = sorted(p for p in config.SAMPLE_LOGS_DIR.iterdir() if p.is_dir())
    cmd_ingest(folders)

    conn = database.connect()
    print("\nDetections (UTC order):")
    for d in database.get_detections(conn):
        print(f"  {d['first_seen']}  {d['severity']:8s} {d['mitre']:10s} {d['title']}")
    conn.close()

    print()
    cmd_verify()
    print()
    cmd_report()
    print("\nNext: open the dashboard with   streamlit run app.py")


def main() -> None:
    parser = argparse.ArgumentParser(description="ARIXA Forensic Timeline (PS-013)")
    sub = parser.add_subparsers(dest="command", required=True)
    p_ingest = sub.add_parser("ingest", help="ingest log files or folders")
    p_ingest.add_argument("paths", nargs="+", help="log file(s) or folder(s)")
    sub.add_parser("verify", help="re-check evidence hashes")
    sub.add_parser("report", help="export the incident report")
    sub.add_parser("demo", help="run all three sample scenarios")
    sub.add_parser("validate", help="score the tool against the three scenarios")
    p_clock = sub.add_parser("clock", help="check every server's clock from its own logs")
    p_clock.add_argument("--apply", nargs=2, metavar=("SOURCE", "SECONDS"),
                         help="re-parse SOURCE with this skew (recorded in the chain of custody)")
    sub.add_parser("export", help="Timesketch JSONL, plaso l2t CSV and STIX 2.1 IOCs into output/exports/")
    p_bundle = sub.add_parser("bundle", help="write the signed case ZIP into output/")
    p_bundle.add_argument("--timestamp", action="store_true",
                          help="add an RFC 3161 time stamp (sends only the seal's SHA-256 to the TSA)")
    p_bundle.add_argument("--tsa", metavar="URL", help=f"time-stamping authority (default {config.TSA_URL})")
    p_bundle.add_argument("--out", metavar="PATH", help="where to write the ZIP")
    p_vb = sub.add_parser("verify-bundle", help="check a case ZIP: files, evidence, custody, signature, time stamp")
    p_vb.add_argument("zip")
    p_vb.add_argument("--key", metavar="FINGERPRINT", help="the signing-key fingerprint you trust")
    p_bench = sub.add_parser("bench", help="speed and memory on synthetic logs (writes output/benchmark.*)")
    p_bench.add_argument("--lines", type=int, default=1_000_000, help="largest size (default 1,000,000)")
    args = parser.parse_args()

    if args.command == "ingest":
        cmd_ingest(args.paths)
    elif args.command == "verify":
        sys.exit(0 if cmd_verify() else 1)
    elif args.command == "report":
        cmd_report()
    elif args.command == "demo":
        cmd_demo()
    elif args.command == "validate":
        sys.exit(0 if cmd_validate() else 1)
    elif args.command == "clock":
        cmd_clock(args.apply)
    elif args.command == "export":
        cmd_export()
    elif args.command == "bundle":
        cmd_bundle(args.timestamp or bool(args.tsa), args.tsa, args.out)
    elif args.command == "bench":
        sys.exit(0 if cmd_bench(args.lines) else 1)
    elif args.command == "verify-bundle":
        sys.exit(0 if cmd_verify_bundle(args.zip, args.key) else 1)


if __name__ == "__main__":
    main()
