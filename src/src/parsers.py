"""
parsers.py - reads log lines and pulls out the useful fields.

The two core formats (the ones the PS-013 brief asks for):
  * 'Linux Auth'   - syslog style, classic or ISO-timestamped (Ubuntu 24.04+, journalctl -o short-iso), e.g.
        Oct  9 02:31:07 bastion01 sshd[2203]: Failed password for root from 203.0.113.45 port 40112 ssh2
        2026-10-09T02:31:07.512318+05:30 bastion01 sshd[2203]: Failed password for root from ...
    and the same messages exported from systemd's journal as JSON ('journalctl -o json'), e.g.
        {"__REALTIME_TIMESTAMP":"1791494043512318","_HOSTNAME":"bastion01","SYSLOG_IDENTIFIER":"sshd",...}
  * 'Nginx Access' - NCSA combined style (Nginx and Apache), e.g.
        203.0.113.99 - - [09/Oct/2026:11:02:00 +0530] "GET /admin/ HTTP/1.1" 404 153 "-" "agent"

Extra format:
  * 'Windows Event' - Windows Security events (4624/4625 logons, 4688 process starts, 4720 new
    account, 1102 log cleared...) as exported by 'wevtutil qe Security /f:xml', PowerShell
    Get-WinEvent ToXml(), Event Viewer "Save as XML", Winlogbeat / NXLog / EvtxECmd JSON lines,
    or a binary .evtx file (read through the optional python-evtx package).

Any line that matches neither format is NOT silently dropped: it becomes a
"parsing gap" with the reason, so the analyst can see what was missed.

Rotated logs compressed by logrotate (auth.log.2.gz) are read through gzip; they are
recognised by their first bytes, not their name.
"""
import gzip
import json
import re
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

from src import normalize

AUTH = "Linux Auth"
ACCESS = "Nginx Access"
WINEVT = "Windows Event"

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
     re.compile(r"^\s*(?P<user>\S+) : (?:TTY=\S+ ; )?PWD=[^;]*? ; USER=(?P<target>\S+) ; "
                r"(?:[A-Z]+=[^;]*? ; )*COMMAND=(?P<cmd>.+)$")),   # no TTY= when run without a terminal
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
        result = {"kind": kind, "severity": severity, "user": user, "ip": ip,
                  "summary": summaries[kind]}
        if kind == "sudo":
            result["command"] = g.get("cmd", "").strip()
        return result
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


# ---------------------------------------------------------------------------
# journald JSON ('journalctl -o json', one JSON object per line)
# ---------------------------------------------------------------------------
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _json_object(line: str):
    """The line as a JSON object (dict), or None if it is not one."""
    if not line.lstrip().startswith("{"):
        return None
    try:
        value = json.loads(line)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def read_journald(rec: dict):
    """
    A journald record -> {"utc", "host", "program", "message"}, or None if it is not one.
    Its time is microseconds since 1970 in UTC, so no time zone has to be assumed.
    """
    stamp = rec.get("_SOURCE_REALTIME_TIMESTAMP") or rec.get("__REALTIME_TIMESTAMP")
    message = rec.get("MESSAGE")
    if stamp is None or message is None:
        return None
    if isinstance(message, list):       # journald writes a message that is not valid UTF-8 as a list of bytes
        message = bytes(b & 0xFF for b in message if isinstance(b, int)).decode("utf-8", "replace")
    try:
        utc = EPOCH + timedelta(microseconds=int(stamp))
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"journald time {stamp!r} is not a count of microseconds") from None
    return {"utc": utc, "host": rec.get("_HOSTNAME"), "message": str(message),
            "program": str(rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "journal")}


# ---------------------------------------------------------------------------
# Windows events
# ---------------------------------------------------------------------------
EVENT_XML_RE = re.compile(r"<Event[\s>].*?</Event>", re.S)
XML_WRAPPER_RE = re.compile(r"^\s*(?:<\?xml[^>]*\?>)?\s*(?:</?Events>\s*)*$")
LOGON_TYPES = {"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
               "8": "network, clear-text password", "9": "new credentials", "10": "remote desktop",
               "11": "cached credentials"}
NOT_A_REMOTE_IP = {"", "-", "::1", "127.0.0.1", "0.0.0.0"}
BUILT_IN_ACCOUNTS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}


def split_records(line: str) -> list:
    """
    One text line -> the records in it. wevtutil and Event Viewer write many <Event> elements
    on a single line, so they are split apart; an XML header or <Events> wrapper alone is no record.
    """
    if "<Event" in line:
        if XML_WRAPPER_RE.match(line):
            return []
        found = EVENT_XML_RE.findall(line)
        if found:
            return found
    return [line]


def read_windows_xml(record: str):
    """One <Event> element -> {"id", "time", "host", "provider", "data"}, or None if it is not one."""
    if not record.lstrip().startswith("<Event"):
        return None
    if "</Event>" not in record:
        raise ValueError("Windows event XML split over several lines (pretty-printed); export one event "
                         "per line with: wevtutil qe Security /f:xml")
    if "<!DOCTYPE" in record or "<!ENTITY" in record:
        raise ValueError("XML with DTD/entity declarations refused (they can be used to blow up memory)")
    try:
        root = ET.fromstring(record)
    except ET.ParseError as exc:
        raise ValueError(f"broken Windows event XML ({exc})") from None
    for el in root.iter():                               # drop the namespaces: {http://...}EventID -> EventID
        el.tag = el.tag.split("}", 1)[-1]
    system = root.find("System")
    if system is None or system.find("EventID") is None:
        return None
    created = system.find("TimeCreated")
    data = {}
    for item in root.iterfind("EventData/Data"):
        data[item.get("Name") or f"Data{len(data)}"] = (item.text or "").strip()
    for item in root.iterfind("UserData//*"):            # e.g. event 1102 keeps its fields under UserData
        if len(item) == 0:
            data.setdefault(item.tag, (item.text or "").strip())
    provider = system.find("Provider")
    return {"id": _int(system.findtext("EventID")),
            "time": created.get("SystemTime") if created is not None else None,
            "host": (system.findtext("Computer") or "").strip() or None,
            "provider": provider.get("Name") if provider is not None else None,
            "data": data}


def read_windows_json(rec: dict):
    """
    A Windows event exported as one JSON object per line -> same shape as read_windows_xml().
    Understands Winlogbeat / Elastic Agent ('winlog' block), NXLog (flat fields) and EvtxECmd
    (fields plus a 'Payload' string). None if the object is not a Windows event.
    """
    win = rec.get("winlog")
    if isinstance(win, dict):                            # Winlogbeat / Elastic Agent
        host = rec.get("host")
        return {"id": _int(win.get("event_id")), "time": rec.get("@timestamp"),
                "host": win.get("computer_name") or (host.get("name") if isinstance(host, dict) else None),
                "provider": win.get("provider_name"), "data": dict(win.get("event_data") or {})}
    if "EventID" not in rec and "EventId" not in rec:
        return None
    data = {k: v for k, v in rec.items() if isinstance(v, (str, int, float)) and not isinstance(v, bool)}
    payload = rec.get("Payload")                         # EvtxECmd keeps EventData as a JSON string
    if isinstance(payload, str) and payload.startswith("{"):
        try:
            items = (json.loads(payload).get("EventData") or {}).get("Data") or []
        except (ValueError, AttributeError):
            items = []
        for item in items if isinstance(items, list) else [items]:
            if isinstance(item, dict) and item.get("@Name"):
                data[item["@Name"]] = str(item.get("#text", ""))
    return {"id": _int(rec.get("EventID", rec.get("EventId"))),
            "time": rec.get("TimeCreated") or rec.get("EventTime") or rec.get("@timestamp"),
            "host": rec.get("Computer") or rec.get("Hostname"),
            "provider": rec.get("Provider") or rec.get("SourceName") or rec.get("ProviderName"),
            "data": data}


def _int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _windows_ip(value):
    ip = str(value or "").strip()
    if ip.lower().startswith("::ffff:"):                 # IPv4 written as IPv6
        ip = ip[7:]
    return None if ip in NOT_A_REMOTE_IP else ip


def _machine_account(user) -> bool:
    """Computer accounts (DC01$) and built-in service identities log on all day; they are not people."""
    name = str(user or "").upper()
    return (not name or name.endswith("$") or name in BUILT_IN_ACCOUNTS
            or name.startswith(("DWM-", "UMFD-")))


def describe_windows(ev: dict) -> dict:
    """Work out kind, user, ip, severity and summary for one Windows event."""
    eid, d = ev["id"], {k: str(v) for k, v in ev["data"].items()}
    target = d.get("TargetUserName") or None
    subject = d.get("SubjectUserName") or None
    ip = _windows_ip(d.get("IpAddress"))
    logon = LOGON_TYPES.get(d.get("LogonType", ""), f"type {d['LogonType']}" if d.get("LogonType") else "")
    how = f" ({logon} logon)" if logon else ""
    if eid == 4625:
        return {"kind": "auth_fail", "severity": "WARN", "user": target, "ip": ip,
                "summary": f"Windows logon failed for '{target}' from {ip or 'this machine'}{how}"}
    if eid == 4624:
        if ip and not _machine_account(target):
            return {"kind": "auth_success", "severity": "INFO", "user": target, "ip": ip,
                    "summary": f"Windows logon succeeded for '{target}' from {ip}{how}"}
        return {"kind": "logon_local", "severity": "INFO", "user": target, "ip": ip,
                "summary": f"Windows logon for '{target}'{how}"}
    if eid in (4634, 4647):
        return {"kind": "session_close", "severity": "INFO", "user": target, "ip": None,
                "summary": f"Windows logoff for '{target}'"}
    if eid == 4688:
        command = d.get("CommandLine") or d.get("NewProcessName") or "?"
        return {"kind": "process", "severity": "INFO", "user": subject, "ip": None, "command": command,
                "summary": f"Process started by '{subject}': {command[:200]}"}
    if eid == 4720:
        return {"kind": "account_created", "severity": "WARN", "user": subject, "ip": None,
                "command": f"new account '{target}'",
                "summary": f"Windows account '{target}' created by '{subject}'"}
    if eid == 1102:
        return {"kind": "log_cleared", "severity": "HIGH", "user": subject, "ip": None,
                "command": "Security log cleared", "summary": f"Security audit log cleared by '{subject}'"}
    if eid == 4740:
        return {"kind": "other", "severity": "WARN", "user": target, "ip": None,
                "summary": f"Windows account '{target}' locked out"}
    if eid == 4672:
        return {"kind": "other", "severity": "INFO", "user": subject, "ip": None,
                "summary": f"Special (admin) privileges assigned to '{subject}' at logon"}
    text = next((v for k, v in d.items() if k.startswith("Data") and v), "")   # unnamed <Data> text, if any
    return {"kind": "other", "severity": "INFO", "user": target or subject, "ip": ip,
            "summary": f"Windows event {eid}" + (f" from {ev['provider']}" if ev.get("provider") else "")
                       + (f": {text[:120]}" if text else "")}


def read_windows(record: str):
    """XML or JSON Windows event -> the read_windows_* dict, or None."""
    if record.lstrip().startswith("<"):
        return read_windows_xml(record)
    rec = _json_object(record)
    return read_windows_json(rec) if rec else None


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
        rec = _json_object(raw)
        j = read_journald(rec) if rec else None
        if j:
            d = describe_auth(j["program"], j["message"])
            d["host"] = j["host"]
            return d
    elif log_format == ACCESS:
        m = ACCESS_RE.match(raw)
        if m:
            return describe_access(m.groupdict())
    elif log_format == WINEVT:
        try:
            ev = read_windows(raw)
        except ValueError:
            ev = None
        if ev and ev["id"] is not None:
            d = describe_windows(ev)
            d["host"] = ev["host"]
            return d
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
        parsed = _parse_structured(line, settings, notes)
        if isinstance(parsed, str):
            return None, parsed                       # the reason it is a gap
        utc, fmt, d = parsed
        ip, user = d["ip"], d["user"]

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


def _parse_structured(line: str, settings: dict, notes: set):
    """
    journald JSON or a Windows event (XML or JSON).
    Returns (utc, log_format, details) or, if the line is neither, the gap reason as a string.
    """
    rec = _json_object(line)
    try:
        j = read_journald(rec) if rec else None
        if j:
            notes.add("journald JSON times are UTC microseconds since 1970 (no time zone assumed)")
            return j["utc"], AUTH, describe_auth(j["program"], j["message"])
        ev = read_windows_json(rec) if rec else read_windows_xml(line)
    except ValueError as exc:
        return f"invalid record: {exc}"
    if not ev:
        return _gap_reason(line)
    if ev["id"] is None:
        return "Windows event without a numeric EventID"
    if not ev["time"]:
        return "Windows event without a time"
    try:
        utc, had_offset = normalize.iso_to_utc(str(ev["time"]), settings["timezone"])
    except (ValueError, IndexError) as exc:
        return f"invalid date/time: {exc}"
    if had_offset:
        notes.add("Windows event times are recorded in UTC (SystemTime); used as written")
    else:
        notes.add(f"Windows event time without offset (e.g. NXLog EventTime); assumed {settings['timezone']}")
    return utc, WINEVT, describe_windows(ev)


def _gap_reason(line: str) -> str:
    """Give a helpful reason why a line could not be read."""
    if re.match(r"^<\d+>\d? ", line):
        return "RFC 5424 syslog with priority header"
    if re.match(r"^\s*\{.*\}\s*$", line):
        return ("JSON record, but neither a journald export (no __REALTIME_TIMESTAMP + MESSAGE) "
                "nor a Windows event (no EventID)")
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
EVTX_MAGIC = b"ElfFile\x00"


def _magic(path, n: int) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


def is_gzip(path) -> bool:
    """True for a gzip file (e.g. a rotated auth.log.2.gz), whatever it is called."""
    return _magic(path, 2) == GZIP_MAGIC


def is_evtx(path) -> bool:
    """True for a binary Windows event log (.evtx), whatever it is called."""
    return _magic(path, 8) == EVTX_MAGIC


def open_log(path):
    """Open a log read-only as text, decompressing gzip on the fly.
    errors="replace" means unreadable bytes become '?' instead of crashing."""
    if is_gzip(path):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


EVTX_HELP = ("binary Windows .evtx log: install the optional 'python-evtx' package "
             "(pip install python-evtx), or export it as text with: wevtutil qe <file>.evtx /lf:true /f:xml")


def _records(path):
    """
    Yield (line_number, record, problem) for every record in a file.
    Text logs: one record per line (several for a wevtutil line holding many <Event>s).
    .evtx: one record per event, its XML put on one line; line_number is the event record number.
    """
    if is_evtx(path):
        try:
            from Evtx.Evtx import Evtx                  # optional: pip install python-evtx
        except ImportError:
            yield 1, "", EVTX_HELP
            return
        with Evtx(str(path)) as log:
            for number, record in enumerate(log.records(), start=1):
                try:
                    number = record.record_num()
                    yield number, re.sub(r">\s+<", "><", record.xml().strip()), None
                except Exception as exc:                # a damaged record must not stop the rest
                    yield number, "", f"damaged .evtx record ({type(exc).__name__})"
        return
    with open_log(path) as f:
        for line_no, raw in enumerate(f, start=1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue                                # blank lines are not evidence
            for record in split_records(line):
                yield line_no, record, None


def parse_stream(path, source_file: str, settings: dict, gaps: list, notes: set):
    """
    Yield the events of a file one at a time, so even a log of millions of lines never has to
    sit in memory. Parsing gaps are appended to `gaps` and assumptions added to `notes` as it goes.
    The file is opened read-only and never changed.
    """
    line_no = 0
    try:
        for line_no, record, problem in _records(path):
            event, reason = (None, problem) if problem else parse_line(record, source_file, settings, notes)
            if event:
                yield event
            else:
                gaps.append({"source_file": source_file, "line_number": line_no,
                             "reason": reason, "raw_line": record})
    except (OSError, EOFError, zlib.error) as exc:       # a damaged or cut-off .gz file
        gaps.append({"source_file": source_file, "line_number": line_no + 1,
                     "reason": f"compressed file is damaged or cut off ({type(exc).__name__}); "
                               f"nothing after line {line_no} could be read",
                     "raw_line": ""})
    if is_gzip(path):
        notes.add("gzip-compressed (rotated) log, read through decompression; "
                  "its SHA-256 covers the .gz file exactly as collected")
    elif is_evtx(path) and line_no:
        notes.add("binary .evtx log read record by record with python-evtx; line numbers are event "
                  "record numbers and its SHA-256 covers the .evtx file exactly as collected")


def parse_file(path, source_file: str, settings: dict):
    """
    Parse every line of a file (plain, gzip-compressed or .evtx).
    Returns (events, gaps, notes). The file is opened read-only and never changed.
    """
    gaps, notes = [], set()
    events = list(parse_stream(path, source_file, settings, gaps, notes))
    return events, gaps, sorted(notes)
