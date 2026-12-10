"""
bench.py - how fast is the pipeline on big logs, and does its memory stay flat?

    python run.py bench [--lines 1000000]

Writes synthetic logs (half Linux auth.log, half nginx access log, one line every ~2 s; admins log
in from their own two machines and now and then from a new one) with ONE
planted attack hidden at 60% of the way through: a web scan, a web shell, an SSH brute force that
succeeds, and a root password-file read. Then runs the real pipeline (hash, read-only copy, parse,
UTC, store, detect, report) in a throw-away case folder and times every stage.

Each size runs in its own Python process, so the peak memory figure belongs to that size alone.
Results: output/benchmark.json and output/benchmark.svg (chart for the README).
"""
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import config

ATTACKER = "203.0.113.200"
EXPECTED_RULES = {"R1", "R2", "R3", "R4", "R5", "R7", "R8"}
IST = timezone(timedelta(hours=5, minutes=30))
START = datetime(2026, 1, 5, 0, 0, 0, tzinfo=IST)       # leaves room for ~15M lines inside one year
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


# ---------------------------------------------------------------------------
# Synthetic logs
# ---------------------------------------------------------------------------
def _syslog_time(t: datetime) -> str:
    return f"{MONTHS[t.month - 1]} {t.day:2d} {t:%H:%M:%S}"


def _web_time(t: datetime) -> str:
    return f"{t.day:02d}/{MONTHS[t.month - 1]}/{t:%Y:%H:%M:%S} +0530"


def _auth_attack(t: datetime) -> list:
    lines, pid = [], 31000
    for i, user in enumerate(["root", "admin", "admin", "oracle", "admin", "root", "admin", "admin"]):
        t += timedelta(seconds=9)
        lines.append(f"{_syslog_time(t)} app01 sshd[{pid + i}]: Failed password for {user} from {ATTACKER} "
                     f"port {40100 + i} ssh2")
    t += timedelta(seconds=20)
    lines.append(f"{_syslog_time(t)} app01 sshd[{pid + 20}]: Accepted password for admin from {ATTACKER} "
                 "port 40190 ssh2")
    t += timedelta(seconds=95)
    lines.append(f"{_syslog_time(t)} app01 sudo:    admin : TTY=pts/3 ; PWD=/home/admin ; USER=root ; "
                 "COMMAND=/usr/bin/cat /etc/shadow")
    return lines


def _web_attack(t: datetime) -> list:
    probes = ["/.env", "/wp-login.php", "/admin/", "/phpmyadmin/", "/.git/config", "/backup.zip",
              "/config.php.bak", "/server-status", "/cgi-bin/test.cgi", "/uploads/", "/api/debug", "/old/"]
    lines = []
    t -= timedelta(minutes=6)
    for path in probes:
        t += timedelta(seconds=4)
        lines.append(f'{ATTACKER} - - [{_web_time(t)}] "GET {path} HTTP/1.1" 404 162 "-" "scan-bench/1.0"')
    for cmd in ("id", "whoami"):
        t += timedelta(seconds=30)
        lines.append(f'{ATTACKER} - - [{_web_time(t)}] "GET /uploads/up.php?cmd={cmd} HTTP/1.1" 200 41 '
                     '"-" "scan-bench/1.0"')
    return lines


def write_logs(total_lines: int, folder: Path, seed: int = 7) -> dict:
    """Write app01_auth.log + web01_access.log with `total_lines` lines between them."""
    rnd = random.Random(seed)
    folder.mkdir(parents=True, exist_ok=True)
    half = total_lines // 2
    attack_at = START + timedelta(seconds=2 * half * 0.6)
    users = ["alice", "bob", "carol", "deploy", "backup", "svc_ci"]
    internal = [f"10.0.{a}.{b}" for a in range(1, 9) for b in range(2, 60)]
    workstations = {u: rnd.sample(internal, 2) for u in users}
    visitors = [f"192.168.{a}.{b}" for a in range(0, 16) for b in range(2, 250)] + \
               [f"198.18.{a}.{b}" for a in range(0, 8) for b in range(1, 250)]
    pages = ["/", "/products", "/cart", "/css/site.css", "/js/app.js", "/api/cart", "/search?q=shoes",
             "/login", "/account"] + [f"/products/{n}" for n in range(1, 400)] + \
            [f"/images/p{n}.webp" for n in range(1, 300)]
    agents = ['"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"', '"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)"',
              '"Mozilla/5.0 (Linux; Android 14)"', '"curl/8.5.0"']
    benign_sudo = ["/usr/bin/systemctl status nginx", "/usr/bin/journalctl -u nginx --since today",
                   "/usr/bin/ls /var/log", "/usr/bin/df -h"]

    auth_path, web_path = folder / "app01_auth.log", folder / "web01_access.log"
    with open(auth_path, "w", encoding="utf-8", newline="\n") as f:
        t, pid, planted, buf = START, 2000, False, []
        for _ in range(half):
            t += timedelta(seconds=rnd.uniform(0.0, 4.0))
            pid += 1
            if not planted and t >= attack_at:
                buf.extend(_auth_attack(t))
                planted = True
            r = rnd.random()
            stamp = _syslog_time(t)
            if r < 0.30:
                buf.append(f"{stamp} app01 CRON[{pid}]: pam_unix(cron:session): session opened for user root "
                           "by (uid=0)")
            elif r < 0.55:
                buf.append(f"{stamp} app01 CRON[{pid}]: pam_unix(cron:session): session closed for user root")
            elif r < 0.75:                                # admins work from their own machines,
                u = rnd.choice(users)                         # now and then from a new one
                ip = rnd.choice(internal) if rnd.random() < 0.002 else rnd.choice(workstations[u])
                buf.append(f"{stamp} app01 sshd[{pid}]: Accepted publickey for {u} from "
                           f"{ip} port {rnd.randint(40000, 65000)} ssh2")
            elif r < 0.95:
                buf.append(f"{stamp} app01 sshd[{pid}]: pam_unix(sshd:session): session closed for user "
                           f"{rnd.choice(users)}")
            elif r < 0.995:
                u = rnd.choice(users)
                buf.append(f"{stamp} app01 sudo:   {u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; "
                           f"COMMAND={rnd.choice(benign_sudo)}")
            else:                                         # rare typo from a normal user
                u = rnd.choice(users)
                buf.append(f"{stamp} app01 sshd[{pid}]: Failed password for {u} from "
                           f"{rnd.choice(workstations[u])} port {rnd.randint(40000, 65000)} ssh2")
            if len(buf) >= 20000:
                f.write("\n".join(buf) + "\n")
                buf = []
        if buf:
            f.write("\n".join(buf) + "\n")

    with open(web_path, "w", encoding="utf-8", newline="\n") as f:
        t, planted, buf = START, False, []
        for _ in range(total_lines - half):
            t += timedelta(seconds=rnd.uniform(0.0, 4.0))
            if not planted and t >= attack_at:
                buf.extend(_web_attack(t))
                planted = True
            r = rnd.random()
            status, size = (200, rnd.randint(300, 90000)) if r < 0.93 else (304, 0) if r < 0.998 else (404, 162)
            path = rnd.choice(pages) if status != 404 else f"/products/{rnd.randint(1000, 9999)}"
            buf.append(f'{rnd.choice(visitors)} - - [{_web_time(t)}] "GET {path} HTTP/1.1" {status} {size} '
                       f'"-" {rnd.choice(agents)}')
            if len(buf) >= 20000:
                f.write("\n".join(buf) + "\n")
                buf = []
        if buf:
            f.write("\n".join(buf) + "\n")
    return {"files": [auth_path, web_path],
            "bytes": auth_path.stat().st_size + web_path.stat().st_size}


# ---------------------------------------------------------------------------
# One measured run (in this process)
# ---------------------------------------------------------------------------
def peak_memory_mb():
    """Peak resident memory of this process so far, in MB (None if the OS will not say)."""
    try:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(peak / (1024 * 1024 if sys.platform == "darwin" else 1024), 1)
    except ImportError:
        pass
    try:
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        c = Counters()
        c.cb = ctypes.sizeof(c)
        psapi = ctypes.WinDLL("psapi")
        kernel = ctypes.WinDLL("kernel32")
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        if psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(c), c.cb):
            return round(c.PeakWorkingSetSize / (1024 * 1024), 1)
    except (OSError, AttributeError):
        pass
    return None


def run_one(lines: int, work: Path) -> dict:
    """Generate `lines` lines in `work`, run the full pipeline there, return the measurements."""
    from src import database, pipeline, report, validate
    t0 = time.perf_counter()
    logs = write_logs(lines, work / "logs")
    generate = time.perf_counter() - t0
    validate._point_config_at(work / "case")

    marks = []
    stats = pipeline.ingest(logs["files"], verbose=False,
                            progress=lambda stage, label, frac: marks.append((stage, time.perf_counter())))
    end = time.perf_counter()
    stages = {"hash_and_copy": 0.0, "parse_utc_store": 0.0, "detect": 0.0, "custody": 0.0}
    names = {"hash": "hash_and_copy", "parse": "parse_utc_store", "detect": "detect", "custody": "custody"}
    for (stage, t), (_, t_next) in zip(marks, marks[1:] + [("end", end)]):
        stages[names[stage]] += t_next - t
    t1 = time.perf_counter()
    conn = database.connect()
    report.export(conn)
    stages["report"] = time.perf_counter() - t1

    found, noise = set(), []
    for d in database.get_detections(conn):
        found.add(d["rule"].split("-")[0])
        if d["source_ip"] != ATTACKER and d["username"] != "admin":
            noise.append(f"{d['rule']}: {d['description'][:140]}")   # an alert on the background noise
    conn.close()
    total = stats["seconds"] + stages["report"]
    return {"lines": lines, "input_mb": round(logs["bytes"] / 1e6, 1), "events": stats["events"],
            "gaps": stats["gaps"], "detections": stats["detections"],
            "seconds": round(total, 2), "lines_per_second": round(lines / total),
            "stages": {k: round(v, 3) for k, v in stages.items()},
            "peak_memory_mb": peak_memory_mb(), "db_mb": round(config.DB_PATH.stat().st_size / 1e6, 1),
            "rules_found": sorted(found), "attack_found": EXPECTED_RULES <= found, "false_alarms": noise,
            "generate_seconds": round(generate, 2)}


# ---------------------------------------------------------------------------
# Several sizes, each in its own process
# ---------------------------------------------------------------------------
def sizes_for(lines: int) -> list:
    """The largest size, plus 1/10 and 1/100 of it when those still have at least 1,000 lines."""
    return sorted({n for n in (lines // 100, lines // 10) if n >= 1_000} | {lines})


def run(lines: int = 1_000_000, say=print) -> dict:
    results = []
    for n in sizes_for(lines):
        with tempfile.TemporaryDirectory(prefix="arixa_bench_") as tmp:
            say(f"  {n:>10,} lines ...", end="", flush=True)
            proc = subprocess.run([sys.executable, "-m", "src.bench", "--one", str(n), "--work", tmp],
                                  cwd=config.PROJECT_DIR, capture_output=True, text=True,
                                  env={**os.environ, "PYTHONIOENCODING": "utf-8"})
            if proc.returncode != 0:
                raise RuntimeError(f"benchmark run for {n} lines failed:\n{proc.stderr[-2000:]}")
            r = json.loads(proc.stdout.strip().splitlines()[-1])
            results.append(r)
            say(f" {r['seconds']:7.2f} s  ({r['lines_per_second']:,} lines/s, peak {r['peak_memory_mb']} MB, "
                f"attack {'found' if r['attack_found'] else 'MISSED'})")
    result = {"created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "machine": {"python": platform.python_version(), "system": f"{platform.system()} {platform.release()}",
                          "processor": platform.processor() or platform.machine(), "cpus": os.cpu_count()},
              "manual_baseline_minutes": config.MANUAL_BASELINE_MINUTES, "runs": results}
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (config.OUTPUT_DIR / "benchmark.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (config.OUTPUT_DIR / "benchmark.svg").write_text(svg_chart(result), encoding="utf-8")
    return result


# ---------------------------------------------------------------------------
# Chart (plain SVG, no plotting library; light and dark mode)
# ---------------------------------------------------------------------------
def _short(n: float) -> str:
    for size, suffix in ((1e6, "M"), (1e3, "k")):
        if n >= size:
            v = n / size
            return f"{v:.0f}{suffix}" if v >= 10 or v == int(v) else f"{v:.1f}{suffix}"
    return f"{n:.0f}"


def _nice_max(v: float) -> tuple:
    """Axis top and tick step: 1, 2 or 5 x 10^k, 3-5 ticks."""
    import math
    if v <= 0:
        return 1.0, 0.25
    exp = 10 ** math.floor(math.log10(v))
    for step in (0.2, 0.25, 0.5, 1, 2, 2.5, 5, 10):
        s = step * exp
        if v / s <= 5:
            return s * math.ceil(v / s - 1e-9), s
    return 10 * exp, 2 * exp


def _bars(x0: float, w: float, title: str, values: list, labels: list, fmt) -> str:
    top, step = _nice_max(max(values) * 1.15)
    y0, h = 70, 170                                  # plot area: from y0 down to y0 + h (baseline)
    parts = [f'<text class="t1" x="{x0}" y="44">{title}</text>']
    tick = 0.0
    while tick <= top + 1e-9:
        y = y0 + h - h * tick / top
        cls = "base" if tick == 0 else "grid"
        parts.append(f'<line class="{cls}" x1="{x0}" x2="{x0 + w}" y1="{y:.1f}" y2="{y:.1f}"/>')
        parts.append(f'<text class="tick" x="{x0 - 6}" y="{y + 4:.1f}" text-anchor="end">{fmt(tick)}</text>')
        tick += step
    slot = w / len(values)
    bw = min(44.0, slot * 0.5)
    for i, (v, lab) in enumerate(zip(values, labels)):
        cx = x0 + slot * (i + 0.5)
        bh = max(h * v / top, 1.0)
        x, y, r = cx - bw / 2, y0 + h - bh, min(4.0, bh)
        path = (f"M{x:.1f},{y0 + h:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} "
                f"H{x + bw - r:.1f} Q{x + bw:.1f},{y:.1f} {x + bw:.1f},{y + r:.1f} V{y0 + h:.1f} Z")
        parts.append(f'<path class="bar" d="{path}"><title>{lab}: {fmt(v)}</title></path>')
        parts.append(f'<text class="val" x="{cx:.1f}" y="{y - 6:.1f}" text-anchor="middle">{fmt(v)}</text>')
        parts.append(f'<text class="tick" x="{cx:.1f}" y="{y0 + h + 18}" text-anchor="middle">{lab}</text>')
    parts.append(f'<text class="tick" x="{x0 + w / 2:.1f}" y="{y0 + h + 36}" text-anchor="middle">'
                 'log size (lines)</text>')
    return "\n".join(parts)


def svg_chart(result: dict) -> str:
    runs = result["runs"]
    labels = [_short(r["lines"]) for r in runs]
    big = runs[-1]
    m = result["machine"]
    speed = _bars(64, 280, "Lines processed per second", [r["lines_per_second"] for r in runs], labels,
                  lambda v: _short(v))
    mem = [r["peak_memory_mb"] or 0 for r in runs]
    memory = _bars(424, 280, "Peak memory (MB)", mem, labels, lambda v: f"{v:.0f}")
    note = (f"{_short(big['lines'])} lines ({big['input_mb']:.0f} MB) in {big['seconds']:.1f} s: hash, copy, parse, "
            f"UTC, store, detect, report. Synthetic auth + nginx logs, one planted attack "
            f"({'found' if big['attack_found'] else 'missed'}).")
    env = f"Python {m['python']}, {m['system']}, {m['cpus']} CPUs. One run per size."
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 320" width="720" height="320" role="img"
 aria-labelledby="title desc" font-family="system-ui, -apple-system, 'Segoe UI', sans-serif">
<title id="title">ARIXA pipeline speed and memory by log size</title>
<desc id="desc">{' '.join(f'{_short(r["lines"])} lines: {r["lines_per_second"]:,} lines per second, peak memory {r["peak_memory_mb"]} MB, {r["seconds"]} seconds.' for r in runs)}</desc>
<style>
  .bg {{ fill: #ffffff; }} .t0 {{ fill: #191919; font-size: 15px; font-weight: 600; }}
  .t1 {{ fill: #191919; font-size: 13px; font-weight: 600; }}
  .tick {{ fill: #666666; font-size: 11px; font-variant-numeric: tabular-nums; }}
  .val {{ fill: #191919; font-size: 12px; font-weight: 600; font-variant-numeric: tabular-nums; }}
  .note {{ fill: #666666; font-size: 11px; }}
  .grid {{ stroke: #e7e7e7; stroke-width: 1; }} .base {{ stroke: #c2c2c2; stroke-width: 1; }}
  .bar {{ fill: #257de0; }}
  @media (prefers-color-scheme: dark) {{
    .bg {{ fill: #191919; }} .t0, .t1, .val {{ fill: #efefef; }} .tick, .note {{ fill: #9c9c9c; }}
    .grid {{ stroke: #303030; }} .base {{ stroke: #474747; }} .bar {{ fill: #338ced; }}
  }}
</style>
<rect class="bg" width="720" height="320" rx="8"/>
<text class="t0" x="20" y="22">ARIXA pipeline on synthetic logs of growing size</text>
{speed}
{memory}
<text class="note" x="20" y="296">{note}</text>
<text class="note" x="20" y="311">{env}</text>
</svg>
"""


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--one", type=int, required=True)
    p.add_argument("--work", required=True)
    a = p.parse_args()
    print(json.dumps(run_one(a.one, Path(a.work))))
