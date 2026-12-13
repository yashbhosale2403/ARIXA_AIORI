"""
labctl.py - start, stop and attack the local Docker lab from the dashboard.

Only a fixed list of docker commands can run (no text from a request ever reaches the command
line), and only when the lab is switched on for this machine: ARIXA_ENABLE_LAB=1, or a local run
that is not the hosted (Render) deployment. The web layer adds the login and local-address checks.
"""
import os
import secrets
import shutil
import subprocess
import threading
import time
import json
from pathlib import Path

import config

LAB_DIR = config.PROJECT_DIR.parent / "lab"
COMPOSE = LAB_DIR / "docker-compose.yml"
PROJECT = "arixa-lab"
TOKEN_PATH = config.PROJECT_DIR / "keys" / "live_token.txt"
SERVERS = ["web01", "bastion", "db01", "attacker", "normal-traffic"]

# The fixed menu of lab exercises. The web layer and start_attack only ever accept a KEY from
# this dict; the script name and step count come from here, never from the request, so no text
# a caller sends can reach the command line. Each run of a script randomises its own details
# (addresses, users, passwords, paths, timing), so the same key never leaves the same trail.
# "detect" lists the ARIXA rule ids this exercise is meant to trip, for the "was it caught?" badge.
ATTACKS = {
    "scan": {"title": "Web scan", "target": "web01", "mitre": "T1595", "script": "scan.sh",
             "steps": 1, "detect": ["R3-web-scan"],
             "blurb": "Probes web01 for many hidden files, backups and admin pages."},
    "bruteforce": {"title": "SSH brute force", "target": "bastion", "mitre": "T1110",
                   "script": "bruteforce.sh", "steps": 1, "detect": ["R1-brute-force"],
                   "blurb": "A flood of failed SSH logins from one address. Never gets in."},
    "bruteforce_success": {"title": "Brute force + break-in", "target": "bastion",
                           "mitre": "T1110 / T1078", "script": "bruteforce_success.sh", "steps": 2,
                           "detect": ["R1-brute-force", "R2-successful-brute-force"],
                           "blurb": "Guesses passwords, then logs in with the one that works."},
    "spray": {"title": "Password spray", "target": "bastion", "mitre": "T1110", "script": "spray.sh",
              "steps": 1, "detect": ["R9-distributed-brute-force"],
              "blurb": "Many addresses each try a few passwords on one account (a botnet)."},
    "sqli": {"title": "SQL injection", "target": "web01", "mitre": "T1190", "script": "sqli.sh",
             "steps": 1, "detect": ["R5-sqli"],
             "blurb": "Injection payloads in web requests against web01."},
    "traversal": {"title": "Path traversal", "target": "web01", "mitre": "T1190",
                  "script": "traversal.sh", "steps": 1, "detect": ["R5-lfi"],
                  "blurb": "Tries to read /etc/passwd and other files through the web app."},
    "cmdi": {"title": "Command injection", "target": "web01", "mitre": "T1190", "script": "cmdi.sh",
             "steps": 1, "detect": ["R5-cmdi"],
             "blurb": "Shell metacharacters smuggled into web parameters."},
    "xss": {"title": "Cross-site scripting", "target": "web01", "mitre": "T1190", "script": "xss.sh",
            "steps": 1, "detect": ["R5-xss"],
            "blurb": "Script payloads in web parameters against web01."},
    "webshell": {"title": "Web shell", "target": "web01", "mitre": "T1505.003", "script": "webshell.sh",
                 "steps": 1, "detect": ["R5-webshell"],
                 "blurb": "Runs commands through a web shell planted on web01."},
    "privesc": {"title": "Privilege escalation", "target": "bastion", "mitre": "T1548 / T1003.008",
                "script": "privesc.sh", "steps": 3,
                "detect": ["R7-privilege-escalation", "R8-T1003.008"],
                "blurb": "Breaks in, then uses sudo to read /etc/shadow and more."},
    "lateral": {"title": "Lateral movement", "target": "web01 → db01", "mitre": "T1021.004",
                "script": "lateral.sh", "steps": 3, "detect": ["R6-lateral-movement"],
                "blurb": "Web shell on web01, then pivots across to the other servers."},
    "exfil": {"title": "Data theft", "target": "db01", "mitre": "T1005", "script": "exfil.sh",
              "steps": 2, "detect": ["R8-T1005"],
              "blurb": "Reaches db01 through bastion and dumps the database."},
    "full": {"title": "Full attack chain", "target": "all", "mitre": "multiple", "script": "full.sh",
             "steps": 4, "detect": ["R3-web-scan", "R1-brute-force", "R8-T1003.008", "R8-T1005"],
             "blurb": "The whole story: scan → exploit → break in → pivot → steal data."},
}
LEVELS = ("low", "normal", "high")      # how much noise an exercise makes
DEFAULT_ATTACK = "full"


def catalog() -> list[dict]:
    """The attack menu for the UI (no script paths leak out)."""
    return [{"name": n, "title": s["title"], "target": s["target"], "mitre": s["mitre"],
             "blurb": s["blurb"], "steps": s["steps"], "detect": s["detect"]}
            for n, s in ATTACKS.items()]


def enabled() -> bool:
    flag = os.environ.get("ARIXA_ENABLE_LAB")
    if flag is not None:
        return flag.strip().lower() in {"1", "true", "yes"}
    return "RENDER" not in os.environ and COMPOSE.exists()


def live_token() -> str:
    """The shared secret agents send. From ARIXA_LIVE_TOKEN, else made once and kept in keys/."""
    if os.environ.get("ARIXA_LIVE_TOKEN"):
        return os.environ["ARIXA_LIVE_TOKEN"]
    if TOKEN_PATH.exists():
        return TOKEN_PATH.read_text(encoding="utf-8").strip()
    TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    TOKEN_PATH.write_text(token, encoding="utf-8")
    return token


def check_token(sent: str) -> bool:
    return bool(sent) and secrets.compare_digest(sent.encode(), live_token().encode())


def docker_path() -> str | None:
    found = os.environ.get("ARIXA_DOCKER") or shutil.which("docker")
    if found:
        return found
    for guess in (Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/DockerDesktop/resources/bin/docker.exe",
                  Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Docker/Docker/resources/bin/docker.exe",
                  Path("/usr/local/bin/docker"), Path("/usr/bin/docker")):
        if guess.is_file():
            return str(guess)
    return None


# The only commands this module can run.
ACTIONS = {
    "up": ["compose", "-p", PROJECT, "-f", str(COMPOSE), "up", "-d", "--build"],
    "down": ["compose", "-p", PROJECT, "-f", str(COMPOSE), "down", "-v", "--remove-orphans"],
    "ps": ["compose", "-p", PROJECT, "-f", str(COMPOSE), "ps", "-a", "--format", "json"],
}


def _attack_args(script: str, level: str) -> list[str]:
    """docker argv for one attack. `script` and `level` come only from ATTACKS / LEVELS."""
    return ["compose", "-p", PROJECT, "-f", str(COMPOSE), "exec", "-T",
            "-e", f"LEVEL={level}", "attacker", f"/lab/attacks/{script}"]


# Speed of the normal background traffic (multiplier of its usual pace). Only these values are
# accepted; the chosen number is written into the normal-traffic container through stdin, so
# nothing a caller sends ever reaches a command line.
SPEEDS = (0.25, 0.5, 1, 2, 4, 8, 16)
SPEED_FILE = "/tmp/arixa_speed"
_speed = {"value": None, "checked": 0.0}


def _speed_args(command: str) -> list[str]:
    """docker argv to read or write the speed file in the normal-traffic container."""
    tool = {"write": ["tee", SPEED_FILE], "read": ["cat", SPEED_FILE]}[command]
    return ["compose", "-p", PROJECT, "-f", str(COMPOSE), "exec", "-T", "normal-traffic", *tool]


def _docker_quick(args: list, stdin: str = None) -> subprocess.CompletedProcess:
    docker = docker_path()
    if not docker:
        raise RuntimeError("Docker was not found. Install Docker Desktop and start it.")
    return subprocess.run([docker, *args], cwd=str(LAB_DIR), env=_env(), input=stdin, capture_output=True,
                          text=True, timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _as_speed(value) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        v = None
    if v not in SPEEDS:
        raise ValueError("Speed must be one of " + ", ".join(f"{x:g}x" for x in SPEEDS) + ".")
    return v


def set_speed(value) -> float:
    """Make the lab's normal traffic run `value` times its usual pace (one of SPEEDS)."""
    v = _as_speed(value)
    if _job["running"]:
        raise RuntimeError(f"'{_job['action']}' is still running")
    try:
        out = _docker_quick(_speed_args("write"), stdin=f"{v:g}\n")
    except subprocess.TimeoutExpired:
        raise RuntimeError("Docker did not answer in time. Try again.")
    if out.returncode != 0:
        raise RuntimeError("The normal-traffic container is not running. Start the lab first.")
    _speed.update(value=v, checked=time.time())
    return v


def speed(can_read: bool = True) -> float | None:
    """The current traffic speed. Asks the container at most every 15 s until it is known."""
    if _speed["value"] is None and can_read and time.time() - _speed["checked"] > 15:
        _speed["checked"] = time.time()
        try:
            out = _docker_quick(_speed_args("read"))
            if out.returncode == 0:
                _speed["value"] = _as_speed(out.stdout.strip())
            elif "No such file" in (out.stdout + out.stderr):
                _speed["value"] = 1.0           # never set: the script runs at its usual pace
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired):
            pass
    return _speed["value"]


_job = {"action": None, "running": False, "started": None, "finished": None, "ok": None, "output": []}
_ATTACK_BLANK = {"running": False, "step": 0, "label": "", "started": None, "finished": None,
                 "lines": [], "name": None, "level": None, "title": "", "mitre": "", "target": "",
                 "steps": 0, "detect": []}
_attack = dict(_ATTACK_BLANK)
_lock = threading.Lock()


def _env(url: str = None) -> dict:
    env = dict(os.environ)
    env["ARIXA_LIVE_TOKEN"] = live_token()
    docker = docker_path()
    if docker:   # docker needs its helpers (credential store, compose plugin) from the same folder
        env["PATH"] = str(Path(docker).parent) + os.pathsep + env.get("PATH", "")
    if url:
        env["ARIXA_URL"] = url
    return env


def _run(args: list, timeout: int, on_line=None, url: str = None):
    docker = docker_path()
    if not docker:
        raise RuntimeError("Docker was not found. Install Docker Desktop and start it.")
    proc = subprocess.Popen([docker, *args], cwd=str(LAB_DIR), env=_env(url),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            encoding="utf-8", errors="replace",
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    start = time.time()
    for line in proc.stdout:
        if on_line:
            on_line(line.rstrip())
        if time.time() - start > timeout:
            proc.kill()
            break
    return proc.wait()


def start_job(action: str, url: str = None, then=None) -> dict:
    """Run up / down in the background (a first build can take a few minutes)."""
    if action not in ("up", "down"):
        raise ValueError("unknown action")
    with _lock:
        if _job["running"]:
            raise RuntimeError(f"'{_job['action']}' is still running")
        _job.update(action=action, running=True, started=time.time(), finished=None, ok=None, output=[])
        _speed.update(value=None, checked=0.0)     # containers may be recreated: read it again

    def work():
        try:
            code = _run(ACTIONS[action], 900, lambda l: _job["output"].append(l), url)
            _job["ok"] = code == 0
        except Exception as exc:
            _job["output"].append(f"{type(exc).__name__}: {exc}")
            _job["ok"] = False
        if then:
            try:
                then()
            except Exception as exc:
                _job["output"].append(f"{type(exc).__name__}: {exc}")
        _job["output"] = _job["output"][-200:]
        _speed.update(value=None, checked=0.0)
        _job.update(running=False, finished=time.time())
        if action == "down":
            _attack.update(**_ATTACK_BLANK)

    threading.Thread(target=work, daemon=True, name=f"lab-{action}").start()
    return job()


def start_attack(name: str = DEFAULT_ATTACK, level: str = "normal") -> dict:
    """Run one exercise from the ATTACKS menu. `name` and `level` are validated against the
    whitelist here (and again by the web layer), so nothing a caller types reaches the command line."""
    spec = ATTACKS.get(name)
    if spec is None:
        raise ValueError(f"unknown attack '{name}'")
    if level not in LEVELS:
        raise ValueError(f"unknown level '{level}'")
    steps = spec["steps"]
    with _lock:
        if _attack["running"]:
            raise RuntimeError("the attack is already running")
        _attack.update(_ATTACK_BLANK, running=True, step=0, label="starting", started=time.time(),
                       finished=None, lines=[], name=name, level=level, title=spec["title"],
                       mitre=spec["mitre"], target=spec["target"], steps=steps, detect=spec["detect"])

    def on_line(line):
        _attack["lines"].append(line)
        if line.startswith("STEP "):
            n, _, label = line[5:].partition(" ")
            _attack["step"] = int(n.split("/")[0])
            _attack["label"] = label
        elif line.startswith("DONE"):
            _attack["step"], _attack["label"] = steps + 1, "finished"

    def work():
        try:
            code = _run(_attack_args(spec["script"], level), 300, on_line)
            if code != 0 and _attack["step"] <= steps:
                _attack["label"] = f"stopped (exit code {code})"
        except Exception as exc:
            _attack["label"] = f"{type(exc).__name__}: {exc}"
        _attack["lines"] = _attack["lines"][-100:]
        _attack.update(running=False, finished=time.time())

    threading.Thread(target=work, daemon=True, name="lab-attack").start()
    return attack()


def containers() -> list[dict]:
    """State of each lab container (empty list if the lab is not created)."""
    docker = docker_path()
    if not docker:
        return []
    try:
        out = subprocess.run([docker, *ACTIONS["ps"]], cwd=str(LAB_DIR), env=_env(), capture_output=True,
                             text=True, timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return []
    rows = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items = json.loads(line)
        except ValueError:
            continue
        for c in items if isinstance(items, list) else [items]:
            rows.append({"service": c.get("Service"), "state": c.get("State"), "status": c.get("Status"),
                         "health": c.get("Health") or ""})
    order = {s: i for i, s in enumerate(SERVERS)}
    return sorted(rows, key=lambda r: order.get(r["service"], 99))


def job() -> dict:
    return {k: (v[-30:] if k == "output" else v) for k, v in _job.items()}


def attack() -> dict:
    return {k: (v[-30:] if k == "lines" else v) for k, v in _attack.items()}
