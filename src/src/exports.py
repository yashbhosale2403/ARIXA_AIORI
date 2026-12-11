"""
exports.py - hand the timeline to the tools other teams already use.

  timesketch_jsonl()  Timesketch import file: one JSON object per event with the three
                      required fields (message, datetime, timestamp_desc) plus every ARIXA field.
  l2t_csv()           plaso / log2timeline "l2t_csv" (17 columns), the classic super-timeline
                      format that Timeline Explorer, Excel and most DFIR scripts read.
  stix_bundle()       STIX 2.1 bundle of what was learned: attacker IPs as indicators, the
                      MITRE ATT&CK techniques seen, how they connect, and when they were sighted.
                      Only addresses outside private ranges become indicators.

All three are built from the stored timeline, so they match the dashboard and report exactly.
No extra library is needed. The original log line is always carried along (raw_log).
"""
import csv
import io
import ipaddress
import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone

from src import attack_map, database, evidence, normalize, parsers

FILES = {"timesketch": "timeline_timesketch.jsonl", "l2t": "timeline_l2t.csv", "stix": "iocs_stix2.json"}

DATA_TYPES = {parsers.AUTH: "arixa:linux:auth", parsers.ACCESS: "arixa:web:access",
              parsers.WINEVT: "arixa:windows:event"}
SOURCE_TYPES = {parsers.AUTH: "Linux auth log", parsers.ACCESS: "Web access log",
                parsers.WINEVT: "Windows event log"}

# Official MITRE ATT&CK names for every technique the rules can report.
TECHNIQUE_NAMES = {
    "T1595": "Active Scanning",
    "T1078": "Valid Accounts",
    "T1190": "Exploit Public-Facing Application",
    "T1505.003": "Server Software Component: Web Shell",
    "T1136.001": "Create Account: Local Account",
    "T1098": "Account Manipulation",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1548.001": "Abuse Elevation Control Mechanism: Setuid and Setgid",
    "T1110": "Brute Force",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1003.002": "OS Credential Dumping: Security Account Manager",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1021.004": "Remote Services: SSH",
    "T1005": "Data from Local System",
    "T1490": "Inhibit System Recovery",
}

# STIX 2.1 fixed namespace for cyber-observable ids (section 2.9 of the specification).
STIX_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
NOT_EXTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "::/128")]


def _events_with_context(conn):
    """Every event in time order with its host and the detections that flagged it."""
    hosts = parsers.analyst_hosts(database.get_source_notes(conn))
    rules_of = defaultdict(list)
    for d in database.get_detections(conn):
        for i in d["event_ids"]:
            rules_of[i].append(d)
    for e in database.iter_events(conn):
        details = parsers.details_from_raw(e["log_format"], e["raw_log"])
        e["host"] = parsers.host_for(e["source_file"], details, hosts)
        e["detections"] = rules_of.get(e["id"], [])
        yield e


def _iso(ts: str) -> str:
    return normalize.from_iso(ts).strftime("%Y-%m-%dT%H:%M:%S+00:00")


# ---------------------------------------------------------------------------
# Timesketch
# ---------------------------------------------------------------------------
def timesketch_jsonl(conn, out) -> int:
    """Write the Timesketch JSONL to the text stream `out`. Returns the number of events."""
    n = 0
    for e in _events_with_context(conn):
        dt = normalize.from_iso(e["timestamp_utc"])
        row = {
            "message": e["event_summary"],
            "datetime": _iso(e["timestamp_utc"]),
            "timestamp": int(dt.timestamp()) * 1_000_000,
            "timestamp_desc": "Event Recorded",
            "data_type": DATA_TYPES.get(e["log_format"], "arixa:log"),
            "source_short": "LOG",
            "source_long": SOURCE_TYPES.get(e["log_format"], e["log_format"]),
            "arixa_event_id": e["id"],
            "source_file": e["source_file"],
            "log_format": e["log_format"],
            "hostname": e["host"],
            "source_ip": e["source_ip"],
            "username": e["username"],
            "severity": e["severity"],
            "tag": sorted({d["rule"] for d in e["detections"]}),
            "mitre_attack": sorted({d["mitre"] for d in e["detections"] if d["mitre"]}),
            "raw_log": e["raw_log"],
        }
        out.write(json.dumps({k: v for k, v in row.items() if v not in (None, [])}, ensure_ascii=False) + "\n")
        n += 1
    return n


# ---------------------------------------------------------------------------
# plaso l2t_csv
# ---------------------------------------------------------------------------
L2T_HEADER = ["date", "time", "timezone", "MACB", "source", "sourcetype", "type", "user", "host", "short",
              "desc", "version", "filename", "inode", "notes", "format", "extra"]


def _l2t_text(value) -> str:
    """l2t_csv fields never contain line breaks."""
    return str(value).replace("\r", " ").replace("\n", " ") if value not in (None, "") else "-"


def l2t_csv(conn, out) -> int:
    """Write the l2t_csv super-timeline to the text stream `out`. Returns the number of events."""
    w = csv.writer(out, lineterminator="\n")
    w.writerow(L2T_HEADER)
    n = 0
    for e in _events_with_context(conn):
        dt = normalize.from_iso(e["timestamp_utc"])
        notes = "; ".join(f"{d['rule']} {d['mitre'] or ''}".strip() for d in e["detections"])
        extra = "; ".join(f"{k}: {v}" for k, v in (("severity", e["severity"]), ("source_ip", e["source_ip"]),
                                                    ("arixa_event_id", e["id"]), ("raw_log", e["raw_log"])) if v)
        w.writerow([_l2t_text(x) for x in (
            dt.strftime("%m/%d/%Y"), dt.strftime("%H:%M:%S"), "UTC", "....", "LOG",
            SOURCE_TYPES.get(e["log_format"], e["log_format"]), "Event Recorded", e["username"], e["host"],
            e["event_summary"][:80], e["event_summary"], "2", e["source_file"], "-", notes,
            f"arixa/{e['log_format'].lower().replace(' ', '_')}", extra)])
        n += 1
    return n


# ---------------------------------------------------------------------------
# STIX 2.1
# ---------------------------------------------------------------------------
def is_external(ip: str) -> bool:
    """True for a public address. Documentation ranges (203.0.113.0/24 ...) count as external,
    because the synthetic scenarios use them for the attackers."""
    try:
        addr = ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return not any(addr.version == net.version and addr in net for net in NOT_EXTERNAL)


def _sid(kind: str) -> str:
    return f"{kind}--{uuid.uuid4()}"          # STIX domain objects and relationships use random (v4) ids


def _sco_id(kind: str, value: str) -> str:
    # Deterministic id from the contributing property (JSON-canonical {"value": ...}).
    return f"{kind}--{uuid.uuid5(STIX_SCO_NAMESPACE, json.dumps({'value': value}, separators=(',', ':')))}"


def _ts(ts: str) -> str:
    return normalize.from_iso(ts).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _phases(technique: str) -> list:
    return [{"kill_chain_name": "mitre-attack", "phase_name": t.lower().replace(" ", "-")}
            for t in attack_map.TECHNIQUE_TACTICS.get(technique, [])]


def _technique_ref(technique: str) -> dict:
    return {"source_name": "mitre-attack", "external_id": technique,
            "url": "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"}


def stix_bundle(conn) -> dict:
    """The case's indicators and techniques as a STIX 2.1 bundle (a dict; json.dumps it to save)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"   # STIX wants milliseconds
    detections = database.get_detections(conn)
    identity = {"type": "identity", "spec_version": "2.1", "id": _sid("identity"),
                "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
                "name": "ARIXA Forensic Timeline", "identity_class": "system",
                "description": "Log triage tool (AIORI-3 hackathon, PS-013). Findings are rule-based and "
                               "need an analyst's review."}
    objects = [identity]

    patterns = {}
    for d in detections:
        t = d["mitre"]
        if t and t not in patterns:
            patterns[t] = {"type": "attack-pattern", "spec_version": "2.1", "id": _sid("attack-pattern"),
                           "created": now, "modified": now, "created_by_ref": identity["id"],
                           "name": TECHNIQUE_NAMES.get(t, t), "external_references": [_technique_ref(t)],
                           "kill_chain_phases": _phases(t)}
    objects += patterns.values()

    by_ip = defaultdict(list)
    for d in detections:
        if d["source_ip"] and is_external(d["source_ip"]):
            by_ip[d["source_ip"]].append(d)
    for ip, dets in sorted(by_ip.items()):
        kind = "ipv6-addr" if ":" in ip else "ipv4-addr"
        first = min(d["first_seen"] for d in dets)
        last = max(d["last_seen"] or d["first_seen"] for d in dets)
        techniques = sorted({d["mitre"] for d in dets if d["mitre"]})
        worst = max(dets, key=lambda d: database.SEVERITY_RANK.get(d["severity"], 0))
        sco = {"type": kind, "spec_version": "2.1", "id": _sco_id(kind, ip), "value": ip}
        indicator = {
            "type": "indicator", "spec_version": "2.1", "id": _sid("indicator"),
            "created": now, "modified": now, "created_by_ref": identity["id"],
            "name": f"Attacker IP {ip}",
            "description": "; ".join(sorted({f"{d['title']} ({d['rule']})" for d in dets})),
            "indicator_types": ["malicious-activity"],
            "pattern": f"[{kind}:value = '{ip}']", "pattern_type": "stix", "pattern_version": "2.1",
            "valid_from": _ts(first),
            "kill_chain_phases": sorted({(p["kill_chain_name"], p["phase_name"]) for t in techniques
                                         for p in _phases(t)}),
            "confidence": {"CRITICAL": 85, "HIGH": 70, "WARN": 50}.get(worst["severity"], 30),
            "labels": sorted({d["rule"] for d in dets}),
        }
        indicator["kill_chain_phases"] = [{"kill_chain_name": k, "phase_name": p}
                                          for k, p in indicator["kill_chain_phases"]]
        if not indicator["kill_chain_phases"]:
            del indicator["kill_chain_phases"]
        sighting = {"type": "sighting", "spec_version": "2.1", "id": _sid("sighting"),
                    "created": now, "modified": now, "created_by_ref": identity["id"],
                    "sighting_of_ref": indicator["id"], "first_seen": _ts(first), "last_seen": _ts(last),
                    "count": sum(len(d["event_ids"]) for d in dets), "where_sighted_refs": [identity["id"]],
                    "description": f"{len(dets)} detection(s) in the ARIXA timeline"}
        objects += [sco, indicator, sighting]
        for t in techniques:
            objects.append({"type": "relationship", "spec_version": "2.1",
                            "id": _sid("relationship"), "created": now, "modified": now,
                            "created_by_ref": identity["id"], "relationship_type": "indicates",
                            "source_ref": indicator["id"], "target_ref": patterns[t]["id"]})

    report = {"type": "report", "spec_version": "2.1", "id": _sid("report"),
              "created": now, "modified": now, "created_by_ref": identity["id"],
              "name": "ARIXA incident triage",
              "description": f"{len(detections)} detection(s); {len(by_ip)} external attacker IP(s). "
                             "Rule-based findings from log triage; review before sharing further.",
              "report_types": ["threat-report"], "published": now,
              "object_refs": [o["id"] for o in objects if o is not identity] or [identity["id"]]}
    objects.append(report)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


# ---------------------------------------------------------------------------
# Everything at once
# ---------------------------------------------------------------------------
def build_all(conn) -> dict:
    """{file name: bytes} for the three exports."""
    ts, l2t = io.StringIO(), io.StringIO()
    timesketch_jsonl(conn, ts)
    l2t_csv(conn, l2t)
    return {FILES["timesketch"]: ts.getvalue().encode("utf-8"),
            FILES["l2t"]: l2t.getvalue().encode("utf-8"),
            FILES["stix"]: json.dumps(stix_bundle(conn), indent=2).encode("utf-8")}


def write_all(conn, folder) -> dict:
    """Write the three exports into `folder`, log them in the chain of custody, return {name: path}."""
    folder.mkdir(parents=True, exist_ok=True)
    written = {}
    for name, data in build_all(conn).items():
        path = folder / name
        path.write_bytes(data)
        written[name] = path
    evidence.log_custody("EXPORTS_WRITTEN", {name: evidence.sha256_file(p) for name, p in written.items()})
    return written
