"""
local_ai.py - run ARIXA's AI features on this computer with Ollama, so no log text goes to the cloud.

The model server runs in a Docker container (local-ai/docker-compose.yml) that listens on
127.0.0.1 only. Like labctl, this module can run only a fixed list of docker commands; the model
name comes from configuration (OLLAMA_MODEL), is checked against a strict pattern, and never
comes from a web request. Starting is allowed only where the lab is allowed (this computer, not
the hosted copy); the web layer adds the login and local-address checks.

Settings (environment or src/.env):
    OLLAMA_MODEL   model to use, default qwen2.5:7b
    OLLAMA_URL     where Ollama answers, default http://127.0.0.1:11434
"""
import os
import re
import subprocess
import threading
import time

import requests

import config
from src import labctl

AI_DIR = config.PROJECT_DIR.parent / "local-ai"
COMPOSE = AI_DIR / "docker-compose.yml"
COMPOSE_GPU = AI_DIR / "docker-compose.gpu.yml"
PROJECT = "arixa-ai"
CONTAINER = "arixa-ollama"
DEFAULT_MODEL = "qwen2.5:7b"
DEFAULT_URL = "http://127.0.0.1:11434"
TIMEOUT_SECONDS = 180          # a first answer on CPU can be slow; on a GPU it is seconds
MODEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}(:[a-z0-9][a-z0-9._-]{0,63})?$")


def _env_file() -> dict:
    values = {}
    path = config.PROJECT_DIR / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def _setting(name: str, default: str) -> str:
    return (os.environ.get(name) or _env_file().get(name) or default).strip()


def model() -> str:
    name = _setting("OLLAMA_MODEL", DEFAULT_MODEL).lower()
    if not MODEL_RE.match(name):
        raise ValueError(f"OLLAMA_MODEL {name!r} is not a valid model name")
    return name


def url() -> str:
    return _setting("OLLAMA_URL", DEFAULT_URL).rstrip("/")


def can_control() -> bool:
    """Starting / stopping the container is allowed only where the Docker lab is."""
    return labctl.enabled()


# ---------------------------------------------------------------------------
# Is the model server up, and is the model downloaded?
# ---------------------------------------------------------------------------
_status_cache = {"at": 0.0, "value": None}


def status(fresh: bool = False) -> dict:
    """{"running", "model", "model_ready", "loaded", "gpu", "error"}; cached for 3 s."""
    if not fresh and _status_cache["value"] and time.time() - _status_cache["at"] < 3:
        return _status_cache["value"]
    info = {"running": False, "model": None, "model_ready": False, "loaded": False, "gpu": None, "error": None}
    try:
        info["model"] = model()
        tags = requests.get(f"{url()}/api/tags", timeout=1.5).json()
        info["running"] = True
        names = {m.get("name") for m in tags.get("models", [])}
        info["model_ready"] = info["model"] in names or f"{info['model']}:latest" in names
        loaded = requests.get(f"{url()}/api/ps", timeout=1.5).json().get("models", [])
        for m in loaded:
            if m.get("name") in (info["model"], f"{info['model']}:latest"):
                info["loaded"] = True
                info["gpu"] = bool(m.get("size_vram"))
    except ValueError as exc:
        info["error"] = str(exc)
    except (requests.RequestException, AttributeError):
        pass                                    # not running: that is a normal state
    _status_cache.update(at=time.time(), value=info)
    return info


def ready() -> tuple[bool, str]:
    s = status()
    if s["error"]:
        return False, f"Local AI: {s['error']}"
    if not s["running"]:
        return False, "Local AI: not running"
    if not s["model_ready"]:
        return False, f"Local AI: model {s['model']} not downloaded yet"
    if _warming["busy"] and not s["loaded"]:
        return True, f"Local AI: loading {s['model']} into memory..."
    where = " on the GPU" if s["gpu"] else (" on the CPU" if s["loaded"] else "")
    return True, f"Local AI: {s['model']}{where}"


# ---------------------------------------------------------------------------
# Asking the model
# ---------------------------------------------------------------------------
NUM_CTX = 8192            # the warm-up must load the model with the same window, or the
                          # first real question reloads it (about a minute)


def generate(prompt: str) -> str:
    """Send one prompt, return the model's JSON text. Raises on any problem."""
    r = requests.post(f"{url()}/api/chat", timeout=TIMEOUT_SECONDS, json={
        "model": model(),
        "messages": [{"role": "user", "content": prompt}],
        "format": "json",                       # Ollama forces valid JSON output
        "stream": False,
        "keep_alive": "24h",
        "options": {"temperature": 0.2, "num_ctx": NUM_CTX},
    })
    r.raise_for_status()
    return r.json()["message"]["content"]


def _warm_up():
    """Load the model into (GPU) memory now, so the first real question is fast."""
    requests.post(f"{url()}/api/generate", json={"model": model(), "prompt": "", "keep_alive": "24h",
                                                      "options": {"num_ctx": NUM_CTX}},
                  timeout=TIMEOUT_SECONDS).raise_for_status()


_warming = {"busy": False, "since": None}


def warming() -> bool:
    return _warming["busy"]


def warm_up_in_background() -> bool:
    """
    Called when the dashboard opens in Local mode: if the model is downloaded but not in
    memory (after a restart), load it now in the background, so the first story does not
    wait a minute or two. Returns True if a warm-up was started.
    """
    s = status()
    if not (s["running"] and s["model_ready"]) or s["loaded"] or s["error"]:
        return False
    with _lock:
        if _warming["busy"] or _job["running"]:
            return False
        _warming.update(busy=True, since=time.time())

    def work():
        try:
            _warm_up()
        except Exception:
            pass                                  # the story button still works, just slower
        finally:
            _status_cache["at"] = 0.0
            _warming.update(busy=False)

    threading.Thread(target=work, daemon=True, name="local-ai-warm-up").start()
    return True


# ---------------------------------------------------------------------------
# Starting and stopping the container (fixed commands only)
# ---------------------------------------------------------------------------
def _compose(*files) -> list[str]:
    args = ["compose", "-p", PROJECT]
    for f in files:
        args += ["-f", str(f)]
    return args


def _up_args(gpu: bool) -> list[str]:
    return _compose(COMPOSE, *([COMPOSE_GPU] if gpu else [])) + ["up", "-d"]


def _down_args() -> list[str]:
    return _compose(COMPOSE) + ["down"]          # no -v: downloaded models are kept


def _pull_args(name: str) -> list[str]:
    if not MODEL_RE.match(name):
        raise ValueError("bad model name")
    return ["exec", CONTAINER, "ollama", "pull", name]


_job = {"action": None, "running": False, "started": None, "finished": None, "ok": None, "output": []}
_lock = threading.Lock()


def job() -> dict:
    return {k: (v[-12:] if k == "output" else v) for k, v in _job.items()}


SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
ANSI_END_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]$")
LAYER_RE = re.compile(r"^[0-9a-f]{12}$")


def _progress_key(line: str):
    """Lines that redraw the same progress bar share a key: 'pulling <digest>' or a docker layer id."""
    words = line.split()
    if not words:
        return None
    if words[0] == "pulling" and len(words) > 1:
        return "pulling " + words[1].rstrip(":")
    return words[0] if LAYER_RE.match(words[0]) else None


REDRAW_LINES = 8          # how far back a redrawn line is looked for


def _say(line: str):
    line = line.strip(" " + SPINNER).strip()
    if not line:
        return
    # Docker and `ollama pull` redraw a whole block of lines on every update (for example
    # "pulling manifest" and then the bar). Update a recent line in place instead of adding it
    # again: the same progress bar gets its newest value, an identical line is not repeated.
    key = _progress_key(line)
    out = _job["output"]
    for i in range(len(out) - 1, max(len(out) - REDRAW_LINES, 0) - 1, -1):
        if out[i] == line or (key and _progress_key(out[i]) == key):
            out[i] = line
            return
    out.append(line)
    _job["output"] = out[-200:]


def _run(args: list, timeout: int) -> int:
    docker = labctl.docker_path()
    if not docker:
        raise RuntimeError("Docker was not found. Install Docker Desktop and start it.")
    proc = subprocess.Popen([docker, *args], cwd=str(AI_DIR), env=labctl._env(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            encoding="utf-8", errors="replace",
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    start = time.time()
    buf = ""
    while True:
        ch = proc.stdout.read(1)
        if not ch:
            break
        buf += ch
        # A newline, a carriage return or a terminal "redraw" code ends a progress line.
        if ch in "\r\n" or (ch.isalpha() and ANSI_END_RE.search(buf)):
            for part in ANSI_RE.split(buf):
                _say(part)
            buf = ""
        if time.time() - start > timeout:
            proc.kill()
            _say("Timed out.")
            break
    for part in ANSI_RE.split(buf):
        _say(part)
    return proc.wait()


def _start_work():
    _say("Starting the model server with the NVIDIA GPU...")
    if _run(_up_args(gpu=True), 900) != 0:
        _say("The GPU could not be used here; starting on the CPU instead (slower).")
        if _run(_up_args(gpu=False), 900) != 0:
            raise RuntimeError("could not start the local AI container")
    for _ in range(60):                          # wait until Ollama answers
        if status(fresh=True)["running"]:
            break
        time.sleep(1)
    else:
        raise RuntimeError("the local AI container started but Ollama did not answer")
    name = model()
    if not status(fresh=True)["model_ready"]:
        _say(f"Downloading the model {name} (first time only)...")
        if _run(_pull_args(name), 3600) != 0:
            raise RuntimeError(f"could not download the model {name}")
    _say(f"Loading {name} into memory...")
    _warm_up()
    s = status(fresh=True)
    _say(f"Ready: {name} {'on the GPU' if s['gpu'] else 'on the CPU'}.")


def start_job(action: str) -> dict:
    """'start' = run the container, download the model if needed, load it; 'stop' = stop it."""
    if action not in ("start", "stop"):
        raise ValueError("unknown action")
    if not can_control():
        raise PermissionError("Local AI can only be started on the computer running ARIXA.")
    with _lock:
        if _job["running"]:
            raise RuntimeError(f"'{_job['action']}' is still running")
        _job.update(action=action, running=True, started=time.time(), finished=None, ok=None, output=[])

    def work():
        try:
            if action == "start":
                _start_work()
            else:
                if _run(_down_args(), 300) != 0:
                    raise RuntimeError("could not stop the local AI container")
                _say("Stopped. The downloaded model is kept for next time.")
            _job["ok"] = True
        except Exception as exc:
            _say(f"Failed: {exc}")
            _job["ok"] = False
        _status_cache["at"] = 0.0
        _job.update(running=False, finished=time.time())

    threading.Thread(target=work, daemon=True, name=f"local-ai-{action}").start()
    return job()
