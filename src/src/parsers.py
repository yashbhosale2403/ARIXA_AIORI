"""
parsers.py - reads log lines and pulls out the useful fields.

Two formats are supported:
  * 'Linux Auth'   - syslog style, classic or ISO-timestamped (Ubuntu 24.04+, journalctl -o short-iso), e.g.
        Oct  9 02:31:07 bastion01 sshd[2203]: Failed password for root from 203.0.113.45 port 40112 ssh2
        2026-10-09T02:31:07.512318+05:30 bastion01 sshd[2203]: Failed password for root from ...
  * 'Nginx Access' - NCSA combined style (Nginx and Apache), e.g.
        203.0.113.99 - - [09/Oct/2026:11:02:00 +0530] "GET /admin/ HTTP/1.1" 404 153 "-" "agent"

Any line that matches neither format is NOT silently dropped: it becomes a
"parsing gap" with the reason, so the analyst can see what was missed.

Rotated logs compressed by logrotate (auth.log.2.gz) are read through gzip; they are
recognised by their first bytes, not their name.
"""
import gzip
import re
import zlib
from urllib.parse import unquote_plus

from src import normalize

AUTH = "Linux Auth"
ACCESS = "Nginx Access"

# ---------------------------------------------------------------------------
# Line patterns
# ---------------------------------------------------------------------------
# <Mon> <day> <HH:MM:SS> <host> <program>[<pid>]: <message>
SYSLOG_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<program>[A-Za-z0-9_.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

# Same line with an ISO-8601 / RFC 3339 timestamp instead (default rsyslog format on
# Ubuntu 24.04+, and 'journalctl -o short-iso'). The offset is optional.
ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?P<offset>Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<program>[A-Za-z0-9_.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

# <ip> <ident> <user> [<time>] "<method> <path> <protocol>" <status> <bytes> ["<referer>" "<agent>"]
ACCESS_RE = re.compile(
    r'^(?P<ip>[0-9A-Fa-f.:]+) \S+ (?P<user>\S+) '
    r'\[(?P<time>\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?\s*$'
)

# What the message part of an auth.log line can mean. First match wins.
AUTH_MESSAGES = [
    ("auth_fail", "WARN",
     re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")),
    ("auth_success", "INFO",
     re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")),
    ("invalid_user", "WARN",
     re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")),
    ("sudo", "WARN",
     re.compile(r"^\s*(?P<user>\S+) : TTY=\S+ ; PWD=\S+ ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$")),
    ("disconnect", "INFO",
     re.compile(r"Disconnected from user (?P<user>\S+) (?P<ip>\S+)")),
    ("session_open", "INFO",
     re.compile(r"session opened for user (?P<user>\S+)")),
    ("session_close", "INFO",
     re.compile(r"session closed for user (?P<user>\S+)")),
    ("conn_closed", "INFO",
     re.compile(r"Connection closed by (?P<ip>\S+)")),
]

# Request paths that look like attacks. Used for severity and detection. First match wins.
SCRIPT = r"\.(?:php\d?|phtml|jsp|jspx|aspx?|ashx|cgi|pl)"
ATTACK_PATTERNS = [
    # A script with a command parameter, a known web-shell name, or a script inside a folder
    # that should only hold uploads / static files. A plain '?command=' on an API is NOT a shell.
    ("webshell", re.compile(
        SCRIPT + r"\?(?:[^#]*&)?(?:cmd|exec|execute|command)="
        r"|\b(?:shell|c99|r57|wso|b374k|webshell)" + SCRIPT +
        r"|/(?:uploads?|static|img|images|files|media|tmp)/[^?]*" + SCRIPT + r"\b", re.I)),
    # Log4Shell (CVE-2021-44228) lookups, including the usual ${lower:j}ndi obfuscation.
    ("log4shell", re.compile(r"\$\{[^}]{0,40}(?:jndi\s*:|\$\{|lower:|upper:|::-)", re.I)),
    ("sqli", re.compile(
        r"union(?:\s|/\*.*?\*/)+(?:all(?:\s|/\*.*?\*/)+)?select|'\s*or\s*'|'\s*or\s+\d+\s*=\s*\d+"
        r"|\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|;\s*drop\s|information_schema", re.I)),
    ("lfi", re.compile(r"\.\.[/\\]|/etc/(?:passwd|shadow)\b|php://|file://|/proc/self/", re.I)),
    # OS command injection: a shell separator followed by a common command, or $( ... ).
    ("cmdi", re.compile(
        r"(?:;|\||&&|`)\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|rm|chmod|python3?|perl)\b"
        r"|\$\([^)]*\)", re.I)),
    ("xss", re.compile(
        r"<\s*script|javascript\s*:|<[^>]*\bon(?:error|load|mouseover|focus)\s*=|document\.cookie", re.I)),
]

# Severity, MITRE technique and title for each attack type (shared by the parser and rule R5).
ATTACK_LABELS = {
    "webshell": ("CRITICAL", "T1505.003", "Web shell access"),
    "log4shell": ("CRITICAL", "T1190", "Log4Shell (JNDI lookup) attempt"),
    "sqli": ("HIGH", "T1190", "SQL injection attempt"),
    "lfi": ("HIGH", "T1190", "Path traversal / file inclusion attempt"),
    "cmdi": ("HIGH", "T1190", "OS command injection attempt"),
    "xss": ("WARN", "T1190", "Cross-site scripting (XSS) attempt"),
}


def decode_url(text: str, rounds: int = 3) -> str:
    """Undo URL encoding, repeatedly, so double-encoded payloads (%2527 -> %27 -> ') are seen too."""
    for _ in range(rounds):
        decoded = unquote_plus(text)          # %27 -> ' and + -> space
        if decoded == text:
            break
        text = decoded
    return text


def attack_type(path: str, agent: str = None):
    """Return the attack type (see ATTACK_PATTERNS) or None for a request path / user agent."""
    decoded = decode_url(path)
    for name, pattern in ATTACK_PATTERNS:
        if pattern.search(decoded):
            return name
    # Log4Shell payloads are very often sent in the User-Agent header instead of the URL.
    if agent and ATTACK_PATTERNS[1][1].search(decode_url(agent)):
        return "log4shell"
    return None


# ---------------------------------------------------------------------------
# Understanding the message part
# ---------------------------------------------------------------------------
def describe_auth(program: str, message: str) -> dict:
    """Work out kind, user, ip, severity and a short summary for an auth.log message."""
    for kind, severity, pattern in AUTH_MESSAGES:
        m = pattern.search(message)
        if not m:
            continue
        g = m.groupdict()
        user, ip = g.get("user"), g.get("ip")
        summaries = {
            "auth_fail": f"SSH login failed for '{user}' from {ip}",
            "auth_success": f"SSH login succeeded for '{user}' from {ip} ({g.get('method')})",
            "invalid_user": f"SSH attempt with unknown user '{user}' from {ip}",
            "sudo": f"Privileged command (sudo) by '{user}' as {g.get('target')}: {g.get('cmd', '').strip()}",
            "disconnect": f"SSH session ended for '{user}' from {ip}",
            "session_open": f"Session opened for '{user}' ({program})",
            "session_close": f"Session closed for '{user}' ({program})",
            "conn_closed": f"Connection closed by {ip}",
        }
        return {"kind": kind, "severity": severity, "user": user, "ip": ip,
                "summary": summaries[kind]}
    # A well-formed syslog line from a program we do not interpret: keep it as INFO.
    return {"kind": "other", "severity": "INFO", "user": None, "ip": None,
            "summary": f"{program}: {message[:120]}"}


def describe_access(g: dict) -> dict:
    """Work out kind, severity and summary for one web request."""
    status = int(g["status"])
    attack = attack_type(g["path"], g.get("agent"))
    if attack:
        severity = ATTACK_LABELS[attack][0]
    elif status >= 500:
        severity = "WARN"
    else:
        severity = "INFO"
    summary = f"HTTP {status} {g['method']} {g['path'][:150]}"
    if attack:
        summary += f"  [looks like {attack.upper()}]"
    return {"kind": "http", "severity": severity, "status": status, "path": g["path"],
            "method": g["method"], "attack": attack, "summary": summary}


def details_from_raw(log_format: str, raw: str) -> dict:
    """
    Re-read the original raw line and return its details (kind, host, status, path...).
    The detection rules use this, so the raw line stays the single source of truth.
    """
    if log_format == AUTH:
        m = SYSLOG_RE.match(raw) or ISO_SYSLOG_RE.match(raw)
        if m:
            d = describe_auth(m["program"], m["message"])
            d["host"] = m["host"]
            return d
    elif log_format == ACCESS:
        m = ACCESS_RE.match(raw)
        if m:
            return describe_access(m.groupdict())
    return {"kind": "unknown"}


# Web logs name no host in their lines. These file names say nothing about the server either,
# so the folder name is used instead (e.g. web01/access.log -> web01).
GENERIC_LOG_NAMES = {"access", "access_log", "ssl_access", "ssl_access_log", "auth", "secure",
                     "syslog", "messages", "other_vhosts_access"}
HOST_NOTE = "host name set by analyst: "      # source note written when the analyst names a web log's host


def host_for(source_file: str, details: dict, analyst_hosts: dict = None):
    """
    The server an event happened on. Syslog lines carry it; for web logs it is the host the
    analyst gave at upload, else guessed from the file or folder name. None if it cannot be told
    (e.g. a dashboard upload simply called 'access.log').
    """
    if details.get("host"):
        return details["host"]
    if analyst_hosts and analyst_hosts.get(source_file):
        return analyst_hosts[source_file]
    folder, _, name = source_file.rpartition("/")
    stem = re.sub(r"\.(log|txt)$", "", normalize.strip_rotation(name), flags=re.I)   # access.log.1 -> access
    if stem.lower() in GENERIC_LOG_NAMES:
        folder = folder.rsplit("/", 1)[-1]
        return None if not folder or folder.startswith("upload_") else folder
    return re.sub(r"[_.\-]?(ssl_)?access(_log)?$", "", stem, flags=re.I) or None


def analyst_hosts(source_notes: dict) -> dict:
    """{source_file: host} from the 'host name set by analyst' notes stored with each source."""
    return {src: note[len(HOST_NOTE):] for src, notes in source_notes.items()
            for note in notes if note.startswith(HOST_NOTE)}


# ---------------------------------------------------------------------------
# Parsing a whole line / file
# ---------------------------------------------------------------------------
def parse_line(line: str, source_file: str, settings: dict, notes: set):
    """
    Try both formats on one line.
    Returns (event_dict, None) on success or (None, reason) if it is a parsing gap.
    `notes` collects any assumptions we made (year, time zone, skew).
    """
    m = ACCESS_RE.match(line)
    if m:
        g = m.groupdict()
        try:
            utc = normalize.offset_to_utc(g["time"])
        except (ValueError, KeyError) as exc:        # e.g. '32/Oct' or an unknown month name
            return None, f"invalid date/time: {exc}"
        d = describe_access(g)
        user = None if g["user"] == "-" else g["user"]
        fmt, ip = ACCESS, g["ip"]
        notes.add("access.log times carry their own UTC offset; used as written")
    elif SYSLOG_RE.match(line):
        g = SYSLOG_RE.match(line).groupdict()
        try:
            utc, year_notes = normalize.syslog_to_utc(
                g["month"], int(g["day"]), g["time"], settings["timezone"], settings.get("year"))
        except ValueError as exc:                     # e.g. 'Feb 30' or '25:61:00'
            return None, f"invalid date/time: {exc}"
        notes.update(year_notes)
        if settings.get("year"):
            notes.add(f"no year in log; used configured year {settings['year']}")
        notes.add(f"no time zone in log; assumed {settings['timezone']} (DST-aware via zoneinfo)")
        d = describe_auth(g["program"], g["message"])
        fmt, ip, user = AUTH, d["ip"], d["user"]
    elif ISO_SYSLOG_RE.match(line):
        g = ISO_SYSLOG_RE.match(line).groupdict()
        try:
            utc, had_offset = normalize.iso_to_utc(g["ts"], settings["timezone"])
        except ValueError as exc:                     # e.g. '2026-02-30T...' or '+25:00'
            return None, f"invalid date/time: {exc}"
        if had_offset:
            notes.add("ISO-8601 syslog times carry their own UTC offset; used as written")
        else:
            notes.add(f"ISO-8601 syslog time without offset; assumed {settings['timezone']} (DST-aware)")
        d = describe_auth(g["program"], g["message"])
        fmt, ip, user = AUTH, d["ip"], d["user"]
    else:
        return None, _gap_reason(line)

    skew = settings.get("skew_seconds", 0) or 0
    if skew:
        utc = normalize.apply_skew(utc, skew)
        notes.add(f"clock skew correction of {skew:+} seconds applied")

    event = {
        "timestamp_utc": normalize.to_iso(utc),
        "source_file": source_file,
        "log_format": fmt,
        "source_ip": ip,
        "username": user,
        "severity": d["severity"],
        "event_summary": d["summary"],
        "raw_log": line,
    }
    return event, None


def _gap_reason(line: str) -> str:
    """Give a helpful reason why a line could not be read."""
    if re.match(r"^<\d+>\d? ", line):
        return "RFC 5424 syslog with priority header"
    if re.match(r"^\s*\{.*\}\s*$", line):
        return "JSON record (e.g. journald / cloud export), not a text log line"
    if re.match(r"^\d{4}-\d{2}-\d{2}T", line):
        return "ISO-8601 timestamp but not a '<host> <program>: <message>' syslog line"
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} W3SVC", line):
        return "IIS W3C extended log format"
    if re.match(r"^[A-Z][a-z]{2}\s+\d{1,2}\s", line):
        return "looks like syslog but is truncated or incomplete"
    if re.match(r"^[0-9.]+ \S+ \S+ \[", line):
        return "looks like an access.log line but is truncated or incomplete"
    return "unrecognised format"


GZIP_MAGIC = b"\x1f\x8b"


def is_gzip(path) -> bool:
    """True for a gzip file (e.g. a rotated auth.log.2.gz), whatever it is called."""
    with open(path, "rb") as f:
        return f.read(2) == GZIP_MAGIC


def open_log(path):
    """Open a log read-only as text, decompressing gzip on the fly.
    errors="replace" means unreadable bytes become '?' instead of crashing."""
    if is_gzip(path):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def parse_file(path, source_file: str, settings: dict):
    """
    Parse every line of a file (plain or gzip-compressed).
    Returns (events, gaps, notes). The file is opened read-only and never changed.
    """
    events, gaps, notes = [], [], set()
    compressed = is_gzip(path)
    line_no = 0
    with open_log(path) as f:
        try:
            for line_no, raw in enumerate(f, start=1):
                line = raw.rstrip("\r\n")
                if not line.strip():
                    continue                           # blank lines are not evidence
                event, reason = parse_line(line, source_file, settings, notes)
                if event:
                    events.append(event)
                else:
                    gaps.append({"source_file": source_file, "line_number": line_no,
                                 "reason": reason, "raw_line": line})
        except (OSError, EOFError, zlib.error) as exc:  # a damaged or cut-off .gz file
            gaps.append({"source_file": source_file, "line_number": line_no + 1,
                         "reason": f"compressed file is damaged or cut off ({type(exc).__name__}); "
                                   f"nothing after line {line_no} could be read",
                         "raw_line": ""})
    if compressed:
        notes.add("gzip-compressed (rotated) log, read through decompression; "
                  "its SHA-256 covers the .gz file exactly as collected")
    return events, gaps, sorted(notes)
