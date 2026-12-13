"""
detect.py - simple, explainable rules that flag suspicious patterns.

No AI here. Each rule is a few lines of plain Python with a comment saying what
it looks for and which MITRE ATT&CK technique it relates to (as a text label).

Rules:
  R1  5+ failed logins from one IP in a short window       -> HIGH     T1110   brute force
  R2  failed-login streak, then a success from the same IP -> CRITICAL T1078   successful brute force (valid account)
  R3  10+ 404s in 5 min on many different paths, one IP    -> WARN     T1595   scanning
  R4  scan followed by a 200 to an unusual path            -> HIGH     T1190   scan then exploit
  R5  request with a web shell, Log4Shell, SQLi, path traversal, command injection or XSS
      pattern (URL-decoded up to 3 times)                  -> WARN..CRITICAL  T1190 / T1505.003
  R6  login to ANOTHER host shortly after web-shell activity, from the attacker's address or from
      an address that account never used there before       -> HIGH   T1021   possible lateral movement
  R7  sudo shortly after a suspicious login                -> HIGH     T1548   privilege escalation
  R8  sudo command (or Windows process) that is risky on its own (read /etc/shadow, add a user,
      change cron, add an SSH key, set SUID, dump a database; on Windows: net user /add, dump the
      SAM hive, delete shadow copies, encoded PowerShell...), a new Windows account (4720) or a
      cleared Security log (1102)                         -> WARN..CRITICAL, technique per command
  R9  one account guessed from 5+ IPs (10+ failures in 10 min), each IP below the R1
      threshold                                            -> HIGH     T1110   distributed brute force
"""
import bisect
import re
from collections import defaultdict

import config
from src import database, normalize, parsers


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
# Events the rules look at. Everything else (normal page views, session open/close, cron...)
# is skipped while loading, so a timeline of millions of lines does not have to fit in memory.
RULE_KINDS = {"auth_fail", "auth_success", "sudo", "process", "account_created", "log_cleared"}


def _relevant(e: dict) -> bool:
    if e.get("kind") in RULE_KINDS:
        return True
    return e.get("kind") == "http" and (e.get("status") == 404 or bool(e.get("attack")))


def _load(conn) -> list[dict]:
    """The events the rules need, sorted by UTC time, with details re-read from the raw line."""
    hosts = parsers.analyst_hosts(database.get_source_notes(conn))
    events = []
    for e in database.iter_events(conn):
        e.update(parsers.details_from_raw(e["log_format"], e["raw_log"]))
        if not _relevant(e):
            continue
        del e["raw_log"]                       # read above; the rules never need it again (saves memory)
        e["host"] = parsers.host_for(e["source_file"], e, hosts)    # None if a web log's host is unknown
        e["dt"] = normalize.from_iso(e["timestamp_utc"])
        events.append(e)
    return events


def _streaks(events: list, max_gap_seconds: int) -> list[list]:
    """Split time-sorted events into groups where each event is close to the previous one."""
    groups = []
    for e in events:
        if groups and (e["dt"] - groups[-1][-1]["dt"]).total_seconds() <= max_gap_seconds:
            groups[-1].append(e)
        else:
            groups.append([e])
    return groups


def _has_dense_window(group: list, count: int, window_seconds: int) -> bool:
    """True if any `count` consecutive events in the group fit inside `window_seconds`."""
    for i in range(len(group) - count + 1):
        if (group[i + count - 1]["dt"] - group[i]["dt"]).total_seconds() <= window_seconds:
            return True
    return False


def _detection(rule, severity, mitre, title, description, events, ip=None, user=None) -> dict:
    return {
        "rule": rule, "severity": severity, "mitre": mitre, "title": title,
        "description": description, "source_ip": ip, "username": user,
        "first_seen": min(e["timestamp_utc"] for e in events),
        "last_seen": max(e["timestamp_utc"] for e in events),
        "event_ids": [e["id"] for e in events],
    }


def _by_ip(events: list, kind: str) -> dict:
    grouped = defaultdict(list)
    for e in events:
        if e.get("kind") == kind and e.get("source_ip"):
            grouped[e["source_ip"]].append(e)
    return grouped


# ---------------------------------------------------------------------------
# Login rules (SSH, and Windows logons)
# ---------------------------------------------------------------------------
def _logins(events) -> str:
    """'SSH logins', 'Windows logons' or just 'logins', depending on where the events came from."""
    windows = {e["log_format"] == parsers.WINEVT for e in events}
    return "logins" if len(windows) > 1 else ("Windows logons" if True in windows else "SSH logins")


def rule_brute_force(events):
    """R1 + R2: many failed logins from one IP, and whether a success followed."""
    found, suspicious_logins = [], []
    fails_by_ip = _by_ip(events, "auth_fail")
    # Every login attempt per IP, in time order, so R2 can jump straight to "what came next".
    attempts_by_ip = defaultdict(list)
    for e in events:
        if e.get("kind") in ("auth_fail", "auth_success") and e.get("source_ip"):
            attempts_by_ip[e["source_ip"]].append(e)
    times_by_ip = {ip: [e["dt"] for e in tries] for ip, tries in attempts_by_ip.items()}
    for ip, fails in fails_by_ip.items():
        for streak in _streaks(fails, config.BRUTE_FORCE_WINDOW_SECONDS):
            if len(streak) < config.BRUTE_FORCE_MIN_FAILS:
                continue
            if not _has_dense_window(streak, config.BRUTE_FORCE_MIN_FAILS,
                                     config.BRUTE_FORCE_WINDOW_SECONDS):
                continue
            users = sorted({e["username"] for e in streak if e["username"]})
            found.append(_detection(
                "R1-brute-force", "HIGH", "T1110",
                "Possible brute force",
                f"{len(streak)} failed {_logins(streak)} from {ip} against users {', '.join(users)}.",
                streak, ip=ip))

            # R2: the next auth event from this IP is a SUCCESS, soon after the last failure.
            last_fail = streak[-1]
            tries = attempts_by_ip[ip]
            start = bisect.bisect_left(times_by_ip[ip], last_fail["dt"])
            later = [e for e in tries[start:start + 2] if e is not last_fail]   # only later[0] matters
            if later and later[0]["kind"] == "auth_success" and \
                    (later[0]["dt"] - last_fail["dt"]).total_seconds() <= config.SUCCESS_AFTER_FAILS_SECONDS:
                win = later[0]
                found.append(_detection(
                    "R2-successful-brute-force", "CRITICAL", "T1078",      # Valid Accounts
                    "Possible successful brute force",
                    f"After {len(streak)} failures (last at {last_fail['timestamp_utc']}), "
                    f"{ip} logged in successfully as '{win['username']}'.",
                    [win], ip=ip, user=win["username"]))
                suspicious_logins.append(win)
    return found, suspicious_logins


def rule_privilege_escalation(events, suspicious_logins):
    """R7: the same user runs sudo on the same host soon after a suspicious login."""
    found, seen = [], set()
    for login in suspicious_logins:
        # One login can be both a guessed password (R2) and a lateral move (R6): check it once.
        key = login.get("id", id(login))
        if key in seen:
            continue
        seen.add(key)
        sudos = [e for e in events
                 if e.get("kind") == "sudo" and e["username"] == login["username"]
                 and e.get("host") == login.get("host")
                 and 0 <= (e["dt"] - login["dt"]).total_seconds() <= config.PRIV_ESC_WINDOW_SECONDS]
        if sudos:
            cmds = "; ".join(_command(e) for e in sudos)
            found.append(_detection(
                "R7-privilege-escalation", "HIGH", "T1548",
                "Privilege use after suspicious login",
                f"'{login['username']}' used sudo {len(sudos)} time(s) on {login.get('host')} "
                f"after a suspicious login: {cmds}",
                [login] + sudos, ip=login["source_ip"], user=login["username"]))
    return found


# R8: commands that are suspicious whoever runs them. (pattern, MITRE id, title, severity)
# The first block is Linux (sudo), the second Windows (4688 process starts).
SENSITIVE_COMMANDS = [
    (re.compile(r"/etc/shadow"), "T1003.008", "Password hashes read (/etc/shadow)", "HIGH"),
    (re.compile(r"\b(useradd|adduser)\b"), "T1136.001", "Local account created", "HIGH"),
    (re.compile(r"authorized_keys"), "T1098.004", "SSH key added", "HIGH"),
    (re.compile(r"\bcrontab\b|/etc/cron"), "T1053.003", "Scheduled task (cron) changed", "WARN"),
    (re.compile(r"chmod\s+(u\+s|\+s|[46]7[0-7]{2})"), "T1548.001", "SUID bit set", "HIGH"),
    (re.compile(r"\b(pg_dump|mysqldump|mongodump)\b"), "T1005", "Database dumped", "HIGH"),

    (re.compile(r"\bnet1?(?:\.exe)?\s+user\b.*\s/add\b", re.I), "T1136.001", "Local account created", "HIGH"),
    (re.compile(r"\bnet1?(?:\.exe)?\s+(?:local)?group\b.*\badmin.*\s/add\b", re.I),
     "T1098", "Account added to an admin group", "HIGH"),
    (re.compile(r"\breg(?:\.exe)?\s+save\s+\\?\S*hklm\\(?:sam|security|system)\b", re.I),
     "T1003.002", "Registry password hives saved (SAM)", "HIGH"),
    (re.compile(r"mimikatz|sekurlsa::|lsadump::|procdump\S*\s.*lsass", re.I),
     "T1003.001", "Credential dumping (LSASS)", "CRITICAL"),
    (re.compile(r"vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog"
                r"|bcdedit.*recoveryenabled\s+no", re.I),
     "T1490", "Backups / shadow copies deleted", "CRITICAL"),
    (re.compile(r"\bschtasks(?:\.exe)?\s+/create\b", re.I), "T1053.005", "Scheduled task created", "WARN"),
    (re.compile(r"powershell(?:\.exe)?\b.*\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s", re.I),
     "T1059.001", "Encoded PowerShell command", "HIGH"),
    (re.compile(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b", re.I), "T1070.001", "Event log cleared", "HIGH"),
]

# Windows events that are a finding on their own: kind -> (MITRE id, title, severity)
SENSITIVE_EVENTS = {
    "account_created": ("T1136.001", "Local account created", "HIGH"),
    "log_cleared": ("T1070.001", "Event log cleared", "HIGH"),
}


def _command(e: dict) -> str:
    return e.get("command") or e["event_summary"].split(": ", 1)[-1]


def rule_sensitive_commands(events):
    """R8: group risky commands (sudo / Windows processes) and risky Windows events per host + user + technique."""
    grouped = defaultdict(list)
    for e in events:
        kind = e.get("kind")
        if kind in SENSITIVE_EVENTS:
            grouped[(e.get("host"), e["username"]) + SENSITIVE_EVENTS[kind]].append(e)
            continue
        if kind not in ("sudo", "process"):
            continue
        command = _command(e)
        for pattern, mitre, title, severity in SENSITIVE_COMMANDS:
            if pattern.search(command):
                grouped[(e.get("host"), e["username"], mitre, title, severity)].append(e)
    found = []
    for (host, user, mitre, title, severity), hits in grouped.items():
        cmds = "; ".join(sorted({_command(h) for h in hits}))
        found.append(_detection(f"R8-{mitre}", severity, mitre, title,
                                f"'{user}' on {host}: {cmds}", hits, user=user))
    return found


# ---------------------------------------------------------------------------
# Web rules
# ---------------------------------------------------------------------------
def rule_scan_then_exploit(events):
    """R3 + R4: a burst of 404s (scanning), then a 200 to an unusual path."""
    found = []
    http = [e for e in events if e.get("kind") == "http"]
    for ip, requests in _by_ip(http, "http").items():
        not_found = [e for e in requests if e["status"] == 404]
        for burst in _streaks(not_found, config.SCAN_WINDOW_SECONDS):
            if len(burst) < config.SCAN_MIN_404S:
                continue
            # 10 of them must fall inside 5 minutes: a slow trickle of 404s is not a scan burst.
            if not _has_dense_window(burst, config.SCAN_MIN_404S, config.SCAN_WINDOW_SECONDS):
                continue
            # A scanner probes many DIFFERENT paths; a broken update client repeats the same one.
            if len({e["path"] for e in burst}) < config.SCAN_MIN_DISTINCT_PATHS:
                continue
            found.append(_detection(
                "R3-web-scan", "WARN", "T1595",
                "Web scanning (burst of 404s)",
                f"{len(burst)} requests for missing pages from {ip} in "
                f"{int((burst[-1]['dt'] - burst[0]['dt']).total_seconds())} seconds.",
                burst, ip=ip))
            # R4: after the scan, a successful (200) request to a path that looks like an attack.
            end = burst[-1]["dt"]
            hits = [e for e in requests
                    if e["status"] == 200 and e.get("attack")
                    and 0 < (e["dt"] - end).total_seconds() <= config.EXPLOIT_AFTER_SCAN_SECONDS]
            if hits:
                found.append(_detection(
                    "R4-scan-then-exploit", "HIGH", "T1190",
                    "Possible scan then exploit",
                    f"After scanning (ended {burst[-1]['timestamp_utc']}), {ip} got {len(hits)} "
                    "successful response(s) to suspicious paths: "
                    + ", ".join(sorted({h['path'][:60] for h in hits})),
                    hits, ip=ip))
    return found


def rule_attack_patterns(events):
    """R5: any request that looks like a web shell, Log4Shell, SQLi, traversal, command injection or XSS."""
    found = []
    grouped = defaultdict(list)
    for e in events:
        if e.get("kind") == "http" and e.get("attack"):
            grouped[(e["source_ip"], e["attack"])].append(e)
    for (ip, attack), hits in grouped.items():
        severity, mitre, title = parsers.ATTACK_LABELS[attack]
        ok = sum(1 for h in hits if h["status"] == 200)
        found.append(_detection(
            f"R5-{attack}", severity, mitre, title,
            f"{len(hits)} request(s) from {ip} ({ok} answered with 200).",
            hits, ip=ip))
    return found


def rule_lateral_movement(events):
    """
    R6: a successful SSH login to ANOTHER server soon after web-shell activity, that is either
    from the web-shell attacker's address or new for that account (it never logged in to that
    server from that address before the web shell). This only works if both logs are on the same
    (UTC, skew-corrected) clock -
    which is exactly what scenario 3 demonstrates. A login to the web server itself
    (its own access.log + auth.log) is not lateral movement, so it is not flagged here.
    """
    found, suspicious_logins = [], []
    shells = [e for e in events if e.get("attack") == "webshell" and e.get("status") == 200]
    if not shells:
        return found, suspicious_logins
    attacker_ips = {s["source_ip"] for s in shells if s.get("source_ip")}
    logins = [e for e in events if e.get("kind") == "auth_success"]
    # When each account first logged in from each address on each machine. A login that repeats
    # an earlier habit (same account, same address, same machine, first seen before the web shell)
    # is routine admin work, not a pivot: without this a busy server would flag every login.
    first_seen = {}
    for e in logins:
        first_seen.setdefault(_habit(e), e["dt"])
    for login in logins:
        before = [s for s in shells
                  if _other_host(s, login)
                  and 0 <= (login["dt"] - s["dt"]).total_seconds() <= config.LATERAL_WINDOW_SECONDS]
        if not before:
            continue
        from_attacker = login.get("source_ip") in attacker_ips
        if not from_attacker and first_seen[_habit(login)] < before[0]["dt"]:
            continue
        gap = int((login["dt"] - before[-1]["dt"]).total_seconds())
        shell_where = before[-1].get("host") or before[-1]["source_file"]
        why = ("from the web-shell attacker's own address" if from_attacker else
               f"the first time '{login['username']}' logged in from {login['source_ip']} in these logs")
        found.append(_detection(
            "R6-lateral-movement", "HIGH", "T1021.004",
            "Possible lateral movement after web shell",
            f"'{login['username']}' logged in to {login.get('host')} from {login['source_ip']} "
            f"{gap} seconds after web-shell activity on {shell_where}, {why}.",
            [before[-1], login], ip=login["source_ip"], user=login["username"]))
        suspicious_logins.append(login)
    return found, suspicious_logins


def _habit(login: dict) -> tuple:
    return ((login.get("username") or "").lower(), login.get("source_ip"),
            _short_host(login.get("host") or login["source_file"]))


def _short_host(name: str) -> str:
    return name.lower().split(".")[0]          # WEB01.corp.local and web01 are the same machine


def _other_host(shell: dict, login: dict) -> bool:
    """True if the login happened on a different machine from the web shell."""
    if shell.get("host") and login.get("host"):
        return _short_host(shell["host"]) != _short_host(login["host"])
    # The web log's host is unknown (e.g. an upload called just 'access.log'): fall back to
    # 'different log file', and let the analyst name the host at upload to be precise.
    return shell["source_file"] != login["source_file"]


def rule_distributed_brute_force(events, flagged_ips: set):
    """
    R9: many IPs guessing the SAME account, each staying under the per-IP R1 threshold
    (a botnet spreading its attempts so no single address looks noisy).
    """
    found = []
    by_account = defaultdict(list)
    for e in events:
        if e.get("kind") == "auth_fail" and e.get("username") and e.get("source_ip") not in flagged_ips:
            by_account[(e.get("host"), e["username"])].append(e)
    for (host, user), fails in by_account.items():
        for streak in _streaks(fails, config.DISTRIBUTED_WINDOW_SECONDS):
            ips = sorted({e["source_ip"] for e in streak})
            if len(ips) < config.DISTRIBUTED_MIN_IPS or \
                    not _has_dense_window(streak, config.DISTRIBUTED_MIN_FAILS, config.DISTRIBUTED_WINDOW_SECONDS):
                continue
            shown = ", ".join(ips[:5]) + (f" and {len(ips) - 5} more" if len(ips) > 5 else "")
            found.append(_detection(
                "R9-distributed-brute-force", "HIGH", "T1110",
                "Possible distributed brute force",
                f"{len(streak)} failed {_logins(streak)} for '{user}' on {host} from {len(ips)} different IPs "
                f"({shown}); no single IP crossed the per-IP brute-force threshold.",
                streak, user=user))
    return found


# ---------------------------------------------------------------------------
# Run everything
# ---------------------------------------------------------------------------
def run_detections(conn) -> list[dict]:
    events = _load(conn)
    brute, brute_logins = rule_brute_force(events)
    lateral, lateral_logins = rule_lateral_movement(events)
    flagged = {d["source_ip"] for d in brute if d["rule"] == "R1-brute-force"}
    detections = (brute + rule_distributed_brute_force(events, flagged) + lateral
                  + rule_privilege_escalation(events, brute_logins + lateral_logins)
                  + rule_sensitive_commands(events)
                  + rule_scan_then_exploit(events)
                  + rule_attack_patterns(events))
    detections.sort(key=lambda d: (d["first_seen"], d["rule"]))
    database.save_detections(conn, detections)
    return detections
