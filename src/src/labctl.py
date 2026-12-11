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
STEPS = 4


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
    "attack": ["compose", "-p", PROJECT, "-f", str(COMPOSE), "exec", "-T", "attacker", "/lab/attack.sh"],
}

_job = {"action": None, "running": False, "started": None, "finished": None, "ok": None, "output": []}
_attack = {"running": False, "step": 0, "label": "", "started": None, "finished": None, "lines": []}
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


def _run(action: str, timeout: int, on_line=None, url: str = None):
    docker = docker_path()
    if not docker:
        raise RuntimeError("Docker was not found. Install Docker Desktop and start it.")
    proc = subprocess.Popen([docker, *ACTIONS[action]], cwd=str(LAB_DIR), env=_env(url),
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

    def work():
        try:
            code = _run(action, 900, lambda l: _job["output"].append(l), url)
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
        _job.update(running=False, finished=time.time())
        if action == "down":
            _attack.update(running=False, step=0, label="", lines=[], started=None, finished=None)

    threading.Thread(target=work, daemon=True, name=f"lab-{action}").start()
    return job()


def start_attack() -> dict:
    with _lock:
        if _attack["running"]:
            raise RuntimeError("the attack is already running")
        _attack.update(running=True, step=0, label="starting", started=time.time(), finished=None, lines=[])

    def on_line(line):
        _attack["lines"].append(line)
        if line.startswith("STEP "):
            n, _, label = line[5:].partition(" ")
            _attack["step"] = int(n.split("/")[0])
            _attack["label"] = label
        elif line.startswith("DONE"):
            _attack["step"], _attack["label"] = STEPS + 1, "finished"

    def work():
        try:
            code = _run("attack", 300, on_line)
            if code != 0 and _attack["step"] <= STEPS:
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
    return {k: (v[-30:] if k == "lines" else v) for k, v in _attack.items()} | {"steps": STEPS}
