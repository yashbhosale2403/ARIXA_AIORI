"""
attack_map.py - turns detections into two pictures:

  kill_chain()       which MITRE ATT&CK tactics the attackers reached (the "kill chain strip")
  attack_graph_dot() who attacked which host, what they got, and where they went next,
                     as a Graphviz DOT string (Streamlit draws it with st.graphviz_chart)

Both only read existing detections; nothing new is detected here.
"""
import ipaddress
import json
import re
from pathlib import PurePosixPath

from src import database, parsers

# The tactics shown in the strip, in ATT&CK order (id, name, one-line meaning).
TACTICS = [
    ("TA0043", "Reconnaissance", "Looking for a way in"),
    ("TA0001", "Initial Access", "Getting in"),
    ("TA0002", "Execution", "Running commands"),
    ("TA0003", "Persistence", "Staying in"),
    ("TA0004", "Privilege Escalation", "Becoming admin"),
    ("TA0005", "Defense Evasion", "Hiding tracks"),
    ("TA0006", "Credential Access", "Stealing passwords"),
    ("TA0008", "Lateral Movement", "Moving to other hosts"),
    ("TA0009", "Collection", "Gathering data"),
    ("TA0040", "Impact", "Destroying or locking data"),
]

# Which tactic(s) each technique label used by detect.py belongs to.
TECHNIQUE_TACTICS = {
    "T1595": ["Reconnaissance"],
    "T1078": ["Initial Access"],
    "T1190": ["Initial Access"],
    "T1505.003": ["Persistence", "Execution"],      # a web shell keeps access AND runs commands
    "T1136.001": ["Persistence"],
    "T1098.004": ["Persistence"],
    "T1053.003": ["Persistence"],
    "T1548": ["Privilege Escalation"],
    "T1548.001": ["Privilege Escalation"],
    "T1110": ["Credential Access"],
    "T1003.008": ["Credential Access"],
    "T1021.004": ["Lateral Movement"],
    "T1005": ["Collection"],
    # Windows (process starts and Security events)
    "T1098": ["Persistence"],
    "T1053.005": ["Persistence", "Execution"],
    "T1059.001": ["Execution"],
    "T1003.001": ["Credential Access"],
    "T1003.002": ["Credential Access"],
    "T1070.001": ["Defense Evasion"],
    "T1490": ["Impact"],
}

SEVERITY_RANK = database.SEVERITY_RANK

# Short edge labels for the risky-command techniques (keeps the graph compact).
SHORT_LABELS = {"T1003.008": "read /etc/shadow", "T1136.001": "add user", "T1098.004": "add SSH key",
                "T1053.003": "edit cron", "T1548.001": "set SUID", "T1005": "dump DB",
                "T1098": "add to admins", "T1003.002": "dump SAM", "T1003.001": "dump LSASS",
                "T1490": "delete backups", "T1053.005": "add task", "T1059.001": "encoded PowerShell",
                "T1070.001": "clear log"}
R5_LABELS = {"R5-sqli": "SQL injection", "R5-lfi": "path traversal", "R5-cmdi": "command injection",
             "R5-xss": "XSS", "R5-log4shell": "Log4Shell"}


def kill_chain(detections: list) -> list[dict]:
    """One entry per tactic: how many detections, which techniques, worst severity, first time."""
    chain = []
    for tactic_id, name, meaning in TACTICS:
        hits = [d for d in detections if name in TECHNIQUE_TACTICS.get(d["mitre"], [])]
        chain.append({
            "id": tactic_id, "name": name, "meaning": meaning, "count": len(hits),
            "techniques": sorted({d["mitre"] for d in hits}),
            "titles": sorted({d["title"] for d in hits}),
            "severity": max((d["severity"] for d in hits), key=SEVERITY_RANK.get, default=None),
            "first_seen": min((d["first_seen"] for d in hits), default=None),
        })
    return chain


# ---------------------------------------------------------------------------
# Attack graph
# ---------------------------------------------------------------------------
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _is_internal(ip: str) -> bool:
    try:
        return any(ipaddress.ip_address(ip) in net for net in PRIVATE_NETS)
    except ValueError:
        return False


def _host(event: dict, details: dict, hosts: dict = None) -> str:
    """Host name from the syslog header, or a short name for a web server log."""
    if details.get("host"):
        return details["host"]
    name = parsers.host_for(event["source_file"], details, hosts)
    if not name:                                   # host unknown: name it after the upload folder
        path = PurePosixPath(event["source_file"])
        name = path.parent.name or path.stem
    return f"web server\n{name}"


def _q(text: str) -> str:
    """Quote a value for DOT."""
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


class _Graph:
    def __init__(self):
        self.nodes, self.edges = {}, {}

    def node(self, key, label, kind):
        self.nodes.setdefault(key, (label, kind))
        return key

    def edge(self, a, b, label, severity):
        labels, sev = self.edges.get((a, b), (set(), "INFO"))
        labels.add(label)
        self.edges[(a, b)] = (labels, max(sev, severity, key=SEVERITY_RANK.get))


def attack_graph_data(conn, detections: list) -> dict:
    """The attack graph as plain nodes and edges (used by the web showcase)."""
    g = _build(conn, detections)
    return {"nodes": [{"id": k, "label": label, "kind": kind} for k, (label, kind) in g.nodes.items()],
            "edges": [{"from": a, "to": b, "label": sorted(labels), "severity": sev}
                      for (a, b), (labels, sev) in g.edges.items()]}


def attack_graph_dot(conn, detections: list, palette: dict) -> str:
    """The attack graph as Graphviz DOT. palette: colours for the current light/dark theme."""
    g = _build(conn, detections)
    return _to_dot(g, palette)


def _build(conn, detections: list) -> "_Graph":
    """
    Build the graph from detections:
      attacker IP -> host           (brute force, scan, SQL injection, login)
      host -> web shell             (web shell on that server)
      web shell -> internal IP      (pivot)  -> next host  (lateral movement)
      host -> account -> root       (logged in as, then sudo)
      account -> system changes     (Windows: risky commands, new accounts, cleared logs)
    """
    g = _Graph()
    hosts = parsers.analyst_hosts(database.get_source_notes(conn))
    for d in detections:
        events = database.get_events_by_ids(conn, d["event_ids"])
        for e in events:
            e["details"] = parsers.details_from_raw(e["log_format"], e["raw_log"])
        sev, rule = d["severity"], d["rule"]

        def ip_node(ip):
            kind = "internal" if _is_internal(ip) else "attacker"
            return g.node(f"ip:{ip}", ip, kind)

        def host_node(e):
            h = _host(e, e["details"], hosts)
            return g.node(f"host:{h}", h, "host")

        def account_node(e, user=None):
            h = _host(e, e["details"], hosts)
            user = user or e["username"]
            kind = "privileged" if str(user).lower() in ("root", "postgres", "administrator") else "account"
            return g.node(f"acct:{h}:{user}", user, kind)

        first = events[0] if events else None
        if not first:
            continue
        if rule == "R1-brute-force":
            g.edge(ip_node(d["source_ip"]), host_node(first), f"brute force x{len(events)}", sev)
        elif rule == "R2-successful-brute-force":
            g.edge(ip_node(d["source_ip"]), host_node(first),
                   "logon" if first["log_format"] == parsers.WINEVT else "SSH login", sev)
            g.edge(host_node(first), account_node(first), "valid account", sev)
        elif rule == "R9-distributed-brute-force":
            n_ips = len({e["source_ip"] for e in events})
            swarm = g.node(f"swarm:{_host(first, first['details'], hosts)}:{first['username']}",
                           f"{n_ips} IPs\n(distributed)", "attacker")
            g.edge(swarm, host_node(first), f"guess '{first['username']}' x{len(events)}", sev)
        elif rule == "R3-web-scan":
            g.edge(ip_node(d["source_ip"]), host_node(first), f"scan {len(events)}x404", sev)
        elif rule.startswith("R5-") and rule != "R5-webshell":
            g.edge(ip_node(d["source_ip"]), host_node(first), R5_LABELS.get(rule, d["title"]), sev)
        elif rule == "R5-webshell":
            path = first["details"].get("path", "").split("?")[0]
            shell = g.node(f"shell:{_host(first, first['details'], hosts)}:{path}", f"web shell\n{path}", "shell")
            g.edge(ip_node(d["source_ip"]), host_node(first), "uploads shell", sev)
            g.edge(host_node(first), shell, f"{len(events)} commands", sev)
        elif rule == "R6-lateral-movement" and len(events) >= 2:
            shell_evt, login = events[0], events[-1]
            path = shell_evt["details"].get("path", "").split("?")[0]
            shell = g.node(f"shell:{_host(shell_evt, shell_evt['details'], hosts)}:{path}",
                           f"web shell\n{path}", "shell")
            pivot = ip_node(login["source_ip"])
            g.edge(shell, pivot, "pivot", sev)
            how = "logon" if login["log_format"] == parsers.WINEVT else "SSH"
            g.edge(pivot, host_node(login), f"{how} as {login['username']}", sev)
            g.edge(host_node(login), account_node(login), "valid account", sev)
        elif rule == "R7-privilege-escalation" or rule.startswith("R8-"):
            for e in events:
                if e["details"].get("kind") in ("process", "account_created", "log_cleared"):
                    # Windows: the account changed something risky on that machine
                    h = _host(e, e["details"], hosts)
                    changes = g.node(f"changes:{h}", f"system changes\n{h.split('.')[0]}", "impact")
                    g.edge(account_node(e), changes, SHORT_LABELS.get(d["mitre"], d["title"]), sev)
                    continue
                if e["details"].get("kind") != "sudo":
                    continue
                target = re.search(r" as (\S+?):", e["event_summary"])
                if target:
                    label = "sudo" if rule.startswith("R7") else SHORT_LABELS.get(d["mitre"], d["title"])
                    g.edge(account_node(e), account_node(e, target.group(1)), label, sev)
    return g


def _to_dot(g: "_Graph", palette: dict) -> str:
    styles = {
        "attacker": f'shape=box, style="rounded,filled", fillcolor="{palette["attacker"]}", fontcolor="#FFFFFF"',
        "internal": f'shape=box, style="rounded,filled", fillcolor="{palette["internal"]}", fontcolor="#FFFFFF"',
        "host": f'shape=box3d, style="filled", fillcolor="{palette["host"]}", fontcolor="#FFFFFF"',
        "shell": f'shape=note, style="filled", fillcolor="{palette["shell"]}", fontcolor="#FFFFFF"',
        "account": f'shape=ellipse, style="filled", fillcolor="{palette["account"]}", fontcolor="#FFFFFF"',
        "privileged": f'shape=doubleoctagon, style="filled", fillcolor="{palette["privileged"]}", fontcolor="#FFFFFF"',
        "impact": f'shape=folder, style="filled", fillcolor="{palette.get("impact", palette["shell"])}", '
                  f'fontcolor="#FFFFFF"',
    }
    lines = ["digraph attack {",
             f'  graph [rankdir=TB, bgcolor="transparent", pad="0.2", nodesep="0.5", ranksep="0.32", '
             f'fontname="Segoe UI"];',
             f'  node [fontname="Segoe UI", fontsize=13, margin="0.14,0.05", color="{palette["border"]}"];',
             f'  edge [fontname="Segoe UI", fontsize=11, fontcolor="{palette["text"]}", arrowsize=0.7];']
    for key, (label, kind) in g.nodes.items():
        lines.append(f"  {_q(key)} [label={_q(label)}, {styles[kind]}];")
    for (a, b), (labels, sev) in g.edges.items():
        colour = palette["sev"][sev]
        width = {"CRITICAL": 2.6, "HIGH": 1.8}.get(sev, 1.2)
        lines.append(f"  {_q(a)} -> {_q(b)} [label={_q(chr(10).join(sorted(labels)))}, "
                     f'color="{colour}", penwidth={width}];')
    lines.append("}")
    return "\n".join(lines) if g.nodes else ""


# ---------------------------------------------------------------------------
# ATT&CK matrix and attack path (the dashboard's "attack at a glance" views)
# ---------------------------------------------------------------------------
# Official ATT&CK names of every technique ARIXA's rules can report.
TECHNIQUE_NAMES = {
    "T1595": "Active Scanning", "T1078": "Valid Accounts",
    "T1190": "Exploit Public-Facing Application", "T1505.003": "Web Shell",
    "T1136.001": "Create Account: Local Account", "T1098.004": "SSH Authorized Keys",
    "T1053.003": "Scheduled Task/Job: Cron", "T1548": "Abuse Elevation Control Mechanism",
    "T1548.001": "Setuid and Setgid", "T1110": "Brute Force",
    "T1003.008": "/etc/passwd and /etc/shadow", "T1021.004": "Remote Services: SSH",
    "T1005": "Data from Local System", "T1098": "Account Manipulation",
    "T1053.005": "Scheduled Task", "T1059.001": "PowerShell", "T1003.001": "LSASS Memory",
    "T1003.002": "Security Account Manager", "T1070.001": "Clear Windows Event Logs",
    "T1490": "Inhibit System Recovery",
}


def _ids(detection) -> list:
    ids = detection["event_ids"]
    return json.loads(ids) if isinstance(ids, str) else list(ids)


def attack_matrix(detections: list) -> list[dict]:
    """
    One column per tactic, in ATT&CK order. Each column lists every technique ARIXA checks for
    under that tactic; the ones that fired carry their detections, event ids and worst severity.
    A technique checked under two tactics (a web shell both persists and executes) shows in both.
    """
    columns = []
    for tactic_id, name, meaning in TACTICS:
        techniques = []
        for tech in sorted(t for t, tactics in TECHNIQUE_TACTICS.items() if name in tactics):
            hits = [d for d in detections if d["mitre"] == tech]
            event_ids = sorted({i for d in hits for i in _ids(d)})
            techniques.append({
                "id": tech, "name": TECHNIQUE_NAMES.get(tech, tech), "fired": bool(hits),
                "detections": len(hits), "detection_ids": [d["id"] for d in hits if d.get("id")],
                "events": len(event_ids),
                "titles": sorted({d["title"] for d in hits}),
                "severity": max((d["severity"] for d in hits), key=SEVERITY_RANK.get, default=None),
                "first_seen": min((d["first_seen"] for d in hits if d["first_seen"]), default=None),
            })
        techniques.sort(key=lambda t: (not t["fired"], t["first_seen"] or "", t["id"]))
        columns.append({"id": tactic_id, "name": name, "meaning": meaning,
                        "fired": sum(t["fired"] for t in techniques), "techniques": techniques})
    return columns


def _action(rule: str, d: dict, events: list, details: dict) -> str:
    """What the attacker did, in a few words."""
    n = len(events)
    if rule == "R1-brute-force":
        return f"SSH brute force ({n} tries)" if events and events[0]["log_format"] != parsers.WINEVT \
            else f"password guessing ({n} tries)"
    if rule == "R9-distributed-brute-force":
        return f"distributed password guessing ({len({e['source_ip'] for e in events})} IPs)"
    if rule == "R2-successful-brute-force":
        return "guessed the password and logged in"
    if rule == "R3-web-scan":
        return f"scanned the web server ({n} requests)"
    if rule == "R4-scan-then-exploit":
        return "scan, then a hit on a vulnerable page"
    if rule == "R5-webshell":
        return f"used a web shell {details.get('path', '').split('?')[0]}".strip()
    if rule.startswith("R5-"):
        return R5_LABELS.get(rule, d["title"])
    if rule == "R6-lateral-movement":
        return "moved from the web shell to another host"
    if rule == "R7-privilege-escalation":
        return "became root with sudo"
    if rule.startswith("R8-"):
        return SHORT_LABELS.get(d["mitre"], d["title"])
    return d["title"]


def attack_path(conn, detections: list) -> dict:
    """
    The attack as an ordered list of steps: who (attacker IP), where (host), as whom (account) and
    what they did, plus the chain of distinct entities it passes through, for example
    203.0.113.50 -> web01 -> web shell -> 10.0.0.5 -> bastion -> deploy -> root.
    """
    hosts = parsers.analyst_hosts(database.get_source_notes(conn))
    steps = []
    for d in sorted(detections, key=lambda d: (d["first_seen"] or "", d.get("id") or 0)):
        events = database.get_events_by_ids(conn, _ids(d))
        if not events:
            continue
        for e in events:
            e["details"] = parsers.details_from_raw(e["log_format"], e["raw_log"])
        rule = d["rule"]
        # Lateral movement: the step happens on the host the attacker reached, as the account used.
        key_event = events[-1] if rule == "R6-lateral-movement" else events[0]
        host = _host(key_event, key_event["details"], hosts).replace("\n", " ")
        user = key_event.get("username") or d.get("username") or ""
        ip = d.get("source_ip") or key_event.get("source_ip") or ""
        if rule == "R6-lateral-movement":
            ip = key_event.get("source_ip") or ip
        if rule == "R9-distributed-brute-force":
            ip = f"{len({e['source_ip'] for e in events})} IPs"
        target = None
        if rule == "R7-privilege-escalation" or rule.startswith("R8-"):
            for e in events:
                m = re.search(r" as (\S+?):", e.get("event_summary") or "")
                if m:
                    target = m.group(1)
                    break
        tactics = TECHNIQUE_TACTICS.get(d["mitre"], [])
        steps.append({
            "detection_id": d.get("id"), "rule": rule, "time": d["first_seen"], "last": d["last_seen"],
            "severity": d["severity"], "mitre": d["mitre"],
            "technique": TECHNIQUE_NAMES.get(d["mitre"], d["mitre"] or ""),
            "tactic": tactics[0] if tactics else "", "title": d["title"],
            "action": _action(rule, d, events, key_event["details"]),
            "ip": ip, "internal_ip": bool(ip) and _is_internal(ip), "host": host,
            "user": "" if rule.startswith(("R3-", "R4-", "R5-")) else user,   # web requests have no account
            "run_as": target, "events": len(events),
            "_hosts": [_host(e, e["details"], hosts).replace("\n", " ") for e in events[:1]]
            if rule == "R6-lateral-movement" else [],
        })

    for s in steps:
        if s["rule"] == "R7-privilege-escalation" and s["run_as"]:
            s["action"] = f"became {s['run_as']} with sudo"

    # Split the steps into separate incidents: steps belong together when they share an outside
    # attacker IP or a host (lateral movement joins the host it left and the host it reached).
    parent = list(range(len(steps)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner = {}
    for i, s in enumerate(steps):
        keys = {("host", s["host"])} | set(("host", h) for h in s.pop("_hosts", []))
        if s["ip"] and not s["internal_ip"] and not s["ip"].endswith(" IPs"):
            keys.add(("ip", s["ip"]))
        for k in keys:
            if k in owner:
                parent[root(i)] = root(owner[k])
            else:
                owner[k] = i

    groups = {}
    for i in range(len(steps)):
        groups.setdefault(root(i), []).append(i)
    incidents = []
    for members in sorted(groups.values(), key=lambda m: steps[m[0]]["time"] or ""):
        incidents.append({"steps": members, "chain": _chain([steps[i] for i in members], members),
                          "start": steps[members[0]]["time"], "end": max(steps[i]["last"] or "" for i in members),
                          "severity": max((steps[i]["severity"] for i in members), key=SEVERITY_RANK.get)})
    return {"steps": steps, "incidents": incidents}


def _chain(steps: list, numbers: list) -> list:
    """The distinct places and identities a set of steps passes through, in first-reached order."""
    chain, seen = [], set()

    def add(kind, label, step_no):
        if not label or (kind, label) in seen:
            return
        seen.add((kind, label))
        chain.append({"kind": kind, "label": label, "step": step_no})

    for n, s in zip(numbers, steps):
        if s["ip"]:
            add("internal" if s["internal_ip"] else "attacker", s["ip"], n)
        add("host", s["host"], n)
        if s["rule"] == "R5-webshell":
            add("shell", "web shell", n)
        if s["rule"] in ("R2-successful-brute-force", "R6-lateral-movement", "R7-privilege-escalation") \
                or s["rule"].startswith("R8-"):
            add("account", s["user"], n)
        if s["run_as"]:
            add("privileged" if s["run_as"] in ("root", "postgres", "administrator") else "account",
                s["run_as"], n)
        if s["rule"].startswith("R8-") or s["mitre"] in ("T1005", "T1490"):
            add("impact", s["action"], n)
    return chain
