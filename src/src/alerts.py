"""
alerts.py - in live mode, tell someone the moment a serious detection appears, so the analyst
does not have to watch the screen. Posts to a Slack or Discord webhook (or any URL that takes JSON).

Settings, in src/.env (never committed) or the environment:
  ARIXA_ALERT_WEBHOOK       Slack:   https://hooks.slack.com/services/...
                            Discord: https://discord.com/api/webhooks/...
                            Other:   any https URL; it gets {"text": ..., "alerts": [...]}
  ARIXA_ALERT_MIN_SEVERITY  CRITICAL (default), HIGH or WARN
  ARIXA_PUBLIC_URL          optional, e.g. http://127.0.0.1:8000 - adds a dashboard link

Each detection is announced once (the ones already announced are kept in output/alerts_sent.json).
When the live worker starts, the detections already in the case count as announced, so turning
live mode on does not resend old alerts. The webhook address is a secret: it is never logged,
returned by the API or shown in full.
"""
import json
import os
import threading
import urllib.error
import urllib.request

import config
from src import ai_helper, database, evidence

SEVERITY_RANK = database.SEVERITY_RANK
DEFAULT_MIN_SEVERITY = "CRITICAL"
MAX_PER_MESSAGE = 10              # more than this in one go: list 10 and say how many more
TIMEOUT_SECONDS = 8
_lock = threading.Lock()


def _setting(name: str) -> str:
    return (os.environ.get(name) or ai_helper._read_env_file().get(name, "")).strip()


def kind_of(url: str) -> str:
    u = url.lower()
    if u.startswith("https://hooks.slack.com/"):
        return "slack"
    if u.startswith(("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/",
                     "https://ptb.discord.com/api/webhooks/", "https://canary.discord.com/api/webhooks/")):
        return "discord"
    return "webhook"


def settings() -> dict:
    """What is set up. Safe to show: the URL itself is left out."""
    url = _setting("ARIXA_ALERT_WEBHOOK")
    if url and not url.lower().startswith(("https://", "http://127.0.0.1", "http://localhost")):
        url = ""                                   # refuse plain-http webhooks to other machines
    level = _setting("ARIXA_ALERT_MIN_SEVERITY").upper() or DEFAULT_MIN_SEVERITY
    if level not in SEVERITY_RANK:
        level = DEFAULT_MIN_SEVERITY
    return {"configured": bool(url), "kind": kind_of(url) if url else None, "min_severity": level,
            "public_url": _setting("ARIXA_PUBLIC_URL").rstrip("/")}


def _url() -> str:
    return _setting("ARIXA_ALERT_WEBHOOK") if settings()["configured"] else ""


def detection_key(d: dict) -> str:
    """Stays the same while a detection grows (more events), so it is announced once."""
    return "|".join(str(d.get(k) or "") for k in ("rule", "mitre", "source_ip", "username", "first_seen"))


def _sent_path():
    return config.OUTPUT_DIR / "alerts_sent.json"


def _load_sent() -> set:
    try:
        return set(json.loads(_sent_path().read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return set()


def _save_sent(keys: set) -> None:
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    _sent_path().write_text(json.dumps(sorted(keys)), encoding="utf-8")


def baseline(conn) -> None:
    """Count every detection already in the case as announced (called when live mode starts)."""
    with _lock:
        _save_sent(_load_sent() | {detection_key(d) for d in database.get_detections(conn)})


def due(detections: list, min_severity: str) -> list:
    sent = _load_sent()
    floor = SEVERITY_RANK[min_severity]
    return [d for d in detections
            if SEVERITY_RANK.get(d["severity"], 0) >= floor and detection_key(d) not in sent]


# ---------------------------------------------------------------------------
# Message
# ---------------------------------------------------------------------------
def _line(d: dict) -> str:
    who = " · ".join(x for x in (d.get("source_ip") and f"from {d['source_ip']}",
                                 d.get("username") and f"user {d['username']}") if x)
    when = (d.get("first_seen") or "").replace("T", " ").replace("Z", " UTC")
    return f"[{d['severity']}] {d['title']} ({d.get('mitre') or d['rule']})" + (f" - {who}" if who else "") + \
        (f" - first seen {when}" if when else "")


def build_payload(detections: list, kind: str, public_url: str = "", test: bool = False) -> dict:
    shown = detections[:MAX_PER_MESSAGE]
    more = len(detections) - len(shown)
    if test:
        head = "ARIXA test alert: live alerts are set up and reach this channel."
    else:
        worst = max((d["severity"] for d in detections), key=SEVERITY_RANK.get)
        head = f"ARIXA live alert: {len(detections)} new {worst} detection{'s' if len(detections) != 1 else ''}"
    lines = [_line(d) for d in shown] + ([f"...and {more} more"] if more > 0 else [])
    link = f"Open the dashboard: {public_url}/?live=1" if public_url else ""
    text = "\n".join([head] + [f"• {line}" for line in lines] + ([link] if link else []))
    if kind == "slack":
        blocks = [{"type": "header", "text": {"type": "plain_text", "text": head[:150]}}]
        if lines:
            blocks.append({"type": "section", "text": {"type": "mrkdwn",
                           "text": "\n".join(f"• {line}" for line in lines)[:2900]}})
        if link:
            blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": link}]})
        return {"text": text[:3000], "blocks": blocks}
    if kind == "discord":
        return {"content": text[:1990], "allowed_mentions": {"parse": []}}
    return {"text": text, "alerts": [{k: d.get(k) for k in ("rule", "severity", "mitre", "title", "source_ip",
                                                             "username", "first_seen", "last_seen")}
                                     for d in shown]}


def _post(url: str, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "ARIXA-alerts"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as res:
        if res.status >= 300:
            raise RuntimeError(f"HTTP {res.status}")


def _error_text(exc: Exception) -> str:
    """Why a post failed, without the URL (it is a secret)."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code} {exc.reason}"
    if isinstance(exc, urllib.error.URLError):
        return f"could not connect ({type(exc.reason).__name__})"
    return type(exc).__name__


def send(detections: list, test: bool = False) -> dict:
    s = settings()
    if not s["configured"]:
        return {"ok": False, "error": "No webhook set. Add ARIXA_ALERT_WEBHOOK to src/.env."}
    payload = build_payload(detections, s["kind"], s["public_url"], test=test)
    try:
        _post(_url(), payload)
    except Exception as exc:                      # noqa: BLE001 - report every failure the same way
        err = _error_text(exc)
        evidence.log_custody("ALERT_FAILED", {"to": s["kind"], "alerts": len(detections), "test": test,
                                              "error": err})
        return {"ok": False, "error": err, "kind": s["kind"]}
    evidence.log_custody("ALERT_SENT", {"to": s["kind"], "alerts": len(detections), "test": test,
                                        "rules": sorted({d["rule"] for d in detections})})
    return {"ok": True, "kind": s["kind"], "alerts": len(detections)}


def notify_new(conn, background: bool = True) -> list:
    """Announce detections that are new since the last call. Returns the ones announced."""
    s = settings()
    with _lock:
        new = due(database.get_detections(conn), s["min_severity"])
        if not new:
            return []
        # Marked before sending: a webhook that is down must not make every later run resend them.
        _save_sent(_load_sent() | {detection_key(d) for d in new})
    if s["configured"]:
        if background:
            threading.Thread(target=send, args=(new,), name="arixa-alert", daemon=True).start()
        else:
            send(new)
    return new


def test() -> dict:
    """Send a test message (with one sample line) so the analyst can see it arrive."""
    sample = {"rule": "R5-webshell", "severity": "CRITICAL", "mitre": "T1505.003", "title": "Web shell access (test)",
              "source_ip": "203.0.113.77", "username": None, "first_seen": evidence.now_utc_iso()}
    return send([sample], test=True)
