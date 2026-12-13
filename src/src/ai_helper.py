"""
ai_helper.py - OPTIONAL AI helper. The tool works fully without it.

Two places the AI can run, picked with the Local / Cloud switch on the dashboard:
  * "local" - an Ollama model in a Docker container on this computer (src/local_ai.py).
              Nothing leaves the machine. If it fails we use the rule-based result,
              never the cloud.
  * "cloud" - Google Gemini, only if GEMINI_API_KEY is set (environment or .env file).

Safety rules built in (both modes):
  * IPs and usernames are replaced with tokens (IP_1, USER_2) BEFORE anything is
    sent, and mapped back locally afterwards.
  * Only small pieces are sent (flagged events or gap lines), never whole logs.
  * Every call is written to the chain-of-custody log with the model name and a
    SHA-256 hash of the exact prompt (the hash, not the text).
  * Answers must be JSON and are validated. Anything odd -> fall back to the
    normal, non-AI result.
  * The AI never writes or runs SQL. It only returns a small filter; our own
    code (database.search) runs the query.
"""
import json
import os
import re

import config
from src import database, evidence, local_ai, normalize, report

PLACEHOLDER_KEYS = {"", "your_key_here"}
MODES = ("local", "cloud")


# ---------------------------------------------------------------------------
# Is AI available?
# ---------------------------------------------------------------------------
def _read_env_file() -> dict:
    """Tiny .env reader (KEY=value lines) so we do not need another package."""
    values = {}
    env_path = config.PROJECT_DIR / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def get_api_key():
    key = os.environ.get("GEMINI_API_KEY") or _read_env_file().get("GEMINI_API_KEY", "")
    return None if key in PLACEHOLDER_KEYS else key


def cloud_status() -> tuple[bool, str]:
    if not get_api_key():
        return False, "Cloud AI: no GEMINI_API_KEY set"
    try:
        from google import genai  # noqa: F401
    except ImportError:
        return False, "Cloud AI: google-genai not installed"
    return True, f"Cloud AI: {config.AI_MODEL} (fallback {config.AI_FALLBACK_MODEL})"


def _mode_path():
    return config.OUTPUT_DIR / "ai_mode.txt"


def get_mode() -> str:
    """'local' or 'cloud': the saved switch, else AI_MODE from .env, else cloud."""
    try:
        saved = _mode_path().read_text(encoding="utf-8").strip()
    except OSError:
        saved = ""
    if saved not in MODES:
        saved = (os.environ.get("AI_MODE") or _read_env_file().get("AI_MODE", "")).strip().lower()
    return saved if saved in MODES else "cloud"


def set_mode(mode: str, who: str = "") -> str:
    if mode not in MODES:
        raise ValueError("mode must be 'local' or 'cloud'")
    old = get_mode()
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    _mode_path().write_text(mode + "\n", encoding="utf-8")
    if old != mode:
        evidence.log_custody("AI_MODE_CHANGED", {"from": old, "to": mode, "by": who or "unknown"})
    return mode


def status() -> tuple[bool, str]:
    """(enabled, message) for the place the Local / Cloud switch points at."""
    if get_mode() == "local":
        return local_ai.ready()
    return cloud_status()


# ---------------------------------------------------------------------------
# Redaction: real values never leave the machine
# ---------------------------------------------------------------------------
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TOKEN_RE = re.compile(r"\b(?:IP|USER)_\d+\b")


class Redactor:
    """Swaps IPs and usernames for tokens, and remembers how to swap them back."""

    def __init__(self, usernames=()):
        self.to_token, self.to_real = {}, {}
        # Longest names first so 'admin2' is replaced before 'admin'.
        names = sorted({u for u in usernames if u and len(u) > 1}, key=len, reverse=True)
        self.user_re = re.compile(r"\b(" + "|".join(map(re.escape, names)) + r")\b") if names else None

    def _token(self, real: str, prefix: str) -> str:
        if real not in self.to_token:
            count = sum(1 for t in self.to_real if t.startswith(prefix)) + 1
            token = f"{prefix}_{count}"
            self.to_token[real], self.to_real[token] = token, real
        return self.to_token[real]

    def redact(self, text: str) -> str:
        text = IP_RE.sub(lambda m: self._token(m.group(0), "IP"), text)
        if self.user_re:
            text = self.user_re.sub(lambda m: self._token(m.group(0), "USER"), text)
        return text

    def unredact(self, text: str) -> str:
        return TOKEN_RE.sub(lambda m: self.to_real.get(m.group(0), m.group(0)), text)


def _redactor_for(conn) -> Redactor:
    return Redactor(database.distinct_values(conn, "username"))


# ---------------------------------------------------------------------------
# The one place that talks to a model
# ---------------------------------------------------------------------------
def _ask(prompt: str, feature: str):
    """Send to the model the switch points at. A local failure never goes to the cloud."""
    if get_mode() == "local":
        return _ask_local(prompt, feature)
    return _ask_gemini(prompt, feature)


def _ask_local(prompt: str, feature: str):
    """Same contract as _ask_gemini, but the prompt never leaves this computer."""
    ok, _ = local_ai.ready()
    if not ok:
        return None
    model = local_ai.model()
    evidence.log_custody("AI_CALL", {"feature": feature, "model": model, "where": "local",
                                     "prompt_sha256": evidence.sha256_text(prompt)})
    try:
        data = json.loads(local_ai.generate(prompt))
        if isinstance(data, dict):
            data["_model"] = f"{model} (local)"
            return data
    except Exception as exc:                         # stopped, timeout, bad JSON...
        evidence.log_custody("AI_CALL_FAILED", {"feature": feature, "model": model,
                                                "where": "local", "error": type(exc).__name__})
    return None


def _ask_gemini(prompt: str, feature: str):
    """Send a prompt, expect JSON back. Returns a parsed dict, or None on ANY problem."""
    enabled, _ = cloud_status()
    if not enabled:
        return None
    try:
        from google import genai
        from google.genai import types
        # Time limit per call (in ms) and no automatic retries, so a busy model
        # quickly hands over to the fallback model instead of hanging the dashboard.
        client = genai.Client(api_key=get_api_key(), http_options=types.HttpOptions(
            timeout=config.AI_TIMEOUT_SECONDS * 1000,
            retry_options=types.HttpRetryOptions(attempts=1)))
    except Exception:
        return None

    for model in (config.AI_MODEL, config.AI_FALLBACK_MODEL):
        # Record the call BEFORE sending: model + hash of the exact prompt text.
        evidence.log_custody("AI_CALL", {"feature": feature, "model": model, "where": "cloud",
                                         "prompt_sha256": evidence.sha256_text(prompt)})
        try:
            response = client.models.generate_content(
                model=model, contents=prompt,
                config=types.GenerateContentConfig(response_mime_type="application/json",
                                                   temperature=0.2))
            data = json.loads(response.text)
            if isinstance(data, dict):
                data["_model"] = model
                return data
        except Exception as exc:                     # network, quota, bad JSON, retired model...
            evidence.log_custody("AI_CALL_FAILED", {"feature": feature, "model": model, "where": "cloud",
                                                    "error": type(exc).__name__})
    return None


SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "WARN": 2, "INFO": 3}


def pick_story_events(detections: list, events_by_id: dict, limit: int) -> list[int]:
    """
    Which flagged events the model sees (at most `limit`), so the story is complete:
      1. every alert's first and last event (the last is often the one that matters:
         the successful login after the failures, the last shell command), worst alerts first;
      2. then the newest flagged events, so the end of the attack is never cut off.
    Returned in time order.
    """
    chosen: list[int] = []

    def add(event_id):
        if event_id in events_by_id and event_id not in chosen and len(chosen) < limit:
            chosen.append(event_id)

    ordered = sorted(detections, key=lambda d: (SEV_RANK.get(d["severity"], 9),
                                                 -max((events_by_id[i]["id"] for i in d["event_ids"]
                                                       if i in events_by_id), default=0)))
    for d in ordered:
        ids = sorted((i for i in d["event_ids"] if i in events_by_id),
                     key=lambda i: (events_by_id[i]["timestamp_utc"], i))
        if ids:
            add(ids[0])
            add(ids[-1])
    for e in sorted(events_by_id.values(), key=lambda e: (e["timestamp_utc"], e["id"]), reverse=True):
        add(e["id"])
    return sorted(chosen, key=lambda i: (events_by_id[i]["timestamp_utc"], i))


def _flagged_lines(conn, redactor: Redactor, detections=None) -> tuple[list[str], set]:
    """Flagged events as short redacted text lines, plus the set of their IDs."""
    detections = database.get_detections(conn) if detections is None else detections
    events = {e["id"]: e for e in database.get_events_by_ids(conn, database.flagged_event_ids(conn))}
    picked = [events[i] for i in pick_story_events(detections, events, config.AI_MAX_EVENTS)]
    lines = [redactor.redact(f"[#{e['id']}] {e['timestamp_utc']} {e['severity']} "
                             f"{e['source_file']}: {e['event_summary']}") for e in picked]
    return lines, {e["id"] for e in picked}


def verification(cited: set, sent: set, detections: list, flagged_total: int) -> dict:
    """The numbers shown next to an AI story. Every cited ID was checked against the case."""
    alerts_cited = sum(1 for d in detections if cited & set(d["event_ids"]))
    return {"cited": len(cited), "verified": len(cited & sent), "alerts": len(detections),
            "alerts_cited": alerts_cited, "events_sent": len(sent), "events_flagged": flagged_total}


# ---------------------------------------------------------------------------
# Feature 1: "Explain this incident"
# ---------------------------------------------------------------------------
def bracket_citations(text: str) -> str:
    """Turn bare "#12" citations into "[#12]"; text already inside [...] is left as it is."""
    parts = re.split(r"(\[[^\]]*\])", text)
    return "".join(part if part.startswith("[") else re.sub(r"(?<![\w#])#(\d+)\b", r"[#\1]", part)
                   for part in parts)


def explain_incident(conn) -> dict:
    """
    Returns {"source": "ai"|"rule-based", "text": ..., "model": ...}.
    The AI narrative is only kept if every [#id] it cites is a real flagged event.
    """
    fallback = {"source": "rule-based", "text": report.rule_based_summary(conn), "model": None}
    redactor = _redactor_for(conn)
    all_detections = database.get_detections(conn)
    lines, valid_ids = _flagged_lines(conn, redactor, all_detections)
    if not lines:
        return fallback
    detections = []
    for d in all_detections:
        key = sorted(set(d["event_ids"]) & valid_ids)
        refs = f" Events: {', '.join(f'#{i}' for i in key[:6])}{' ...' if len(key) > 6 else ''}." if key else ""
        detections.append(redactor.redact(f"{d['severity']} {d['title']} ({d['mitre']}): {d['description']}{refs}"))

    prompt = (
        "You are assisting a defensive security analyst. Below are already-flagged events "
        "from a synthetic incident timeline (times are UTC; IPs and usernames are replaced "
        "by tokens such as IP_1 and USER_1 - keep the tokens exactly as written).\n"
        "Write a short plain-English incident narrative (120-250 words) in time order. "
        "Every factual sentence must cite event IDs in the form [#12]. Use ONLY IDs that "
        "appear below. Do not invent events. Mention every detection, and end with the "
        "latest thing the attacker did.\n"
        'Reply as JSON: {"narrative": "..."}\n\n'
        "DETECTIONS:\n" + "\n".join(detections) + "\n\nFLAGGED EVENTS:\n" + "\n".join(lines))

    data = _ask(prompt, "explain_incident")
    narrative = data.get("narrative") if data else None
    if not isinstance(narrative, str) or not narrative.strip():
        return fallback

    # Smaller (local) models often write "#12" instead of "[#12]": bracket those, then collect
    # every ID, including grouped citations like [#8, #9]. The rule stays the same either way:
    # every cited ID must be a real flagged event.
    narrative = bracket_citations(narrative)
    cited = {int(x) for group in re.findall(r"\[(#[^\]]*)\]", narrative)
             for x in re.findall(r"#\s*(\d+)", group)}
    if not cited or not cited.issubset(valid_ids):  # unknown or missing IDs -> discard
        evidence.log_custody("AI_ANSWER_REJECTED", {
            "feature": "explain_incident", "model": data["_model"],
            "reason": "no event IDs cited" if not cited else "cited events that are not flagged",
            "unknown_ids": sorted(cited - valid_ids)[:20]})
        return fallback

    text = redactor.unredact(narrative)
    check = verification(cited, valid_ids, all_detections, len(database.flagged_event_ids(conn)))
    result = {"source": "ai", "text": text, "model": data["_model"], "verification": check}
    config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    config.AI_SUMMARY_PATH.write_text(json.dumps({
        "label": report.AI_LABEL, "model": data["_model"], "generated_utc": evidence.now_utc_iso(),
        "narrative": text, "cited_event_ids": sorted(cited), "verification": check}, indent=2),
        encoding="utf-8")
    return result


# ---------------------------------------------------------------------------
# Feature 2: natural-language search -> validated JSON filter
# ---------------------------------------------------------------------------
FILTER_KEYS = {"ip", "user", "severity", "after_time", "before_time", "text"}


def _clean_time(value):
    """Accept an ISO time from the AI only if it really parses; return our UTC format."""
    try:
        return normalize.to_iso(normalize.from_iso(str(value)))
    except (ValueError, TypeError):
        return None


def validate_filter(raw: dict, redactor: Redactor):
    """Keep only known keys with sane values. Returns a clean filter dict or None."""
    if not isinstance(raw, dict):
        return None
    clean = {}
    for key, value in raw.items():
        if key not in FILTER_KEYS or value in (None, "", []):
            continue
        if key in ("ip", "user", "text"):
            if not isinstance(value, str) or len(value) > 100:
                return None
            clean[key] = redactor.unredact(value.strip())
        elif key == "severity":
            values = [value] if isinstance(value, str) else value
            if not isinstance(values, list):
                return None
            values = [str(v).upper() for v in values]
            if not all(v in database.SEVERITIES for v in values):
                return None
            clean[key] = values
        else:                                          # after_time / before_time
            t = _clean_time(value)
            if not t:
                return None
            clean[key] = t
    if "ip" in clean and not IP_RE.fullmatch(clean["ip"]):
        return None                                    # an unmapped token or junk -> reject
    return clean


def natural_language_search(conn, question: str) -> dict:
    """
    Returns {"ok": bool, "filter": {...}, "results": [...], "message": str}.
    The AI only proposes a filter; database.search() runs it with safe placeholders.
    """
    redactor = _redactor_for(conn)
    lines, _ = _flagged_lines(conn, redactor)
    s = database.stats(conn)
    prompt = (
        "Convert the analyst's question into a JSON search filter for a security timeline. "
        "Allowed keys only: ip, user, severity (list of INFO/WARN/HIGH/CRITICAL), "
        "after_time, before_time (ISO-8601 UTC like 2026-10-09T08:00:00Z), text. "
        "Omit keys you do not need. IPs and users appear as tokens (IP_1, USER_1); "
        "use the tokens exactly. Return ONLY the JSON object.\n"
        f"Timeline covers {s['first']} to {s['last']}.\n"
        "Key flagged events for context:\n" + "\n".join(lines) +
        "\n\nQUESTION: " + redactor.redact(question))

    data = _ask(prompt, "natural_language_search")
    if data is None:
        return {"ok": False, "filter": None, "results": [],
                "message": "AI did not return a usable answer - use the normal filters instead."}
    data.pop("_model", None)
    clean = validate_filter(data, redactor)
    if clean is None:
        return {"ok": False, "filter": data, "results": [],
                "message": "AI filter failed validation and was ignored."}
    results = database.search(conn, ip=clean.get("ip"), user=clean.get("user"),
                              severity=clean.get("severity"), after=clean.get("after_time"),
                              before=clean.get("before_time"), text=clean.get("text"))
    return {"ok": True, "filter": clean, "results": results,
            "message": f"{len(results)} event(s) matched the AI-proposed filter."}


# ---------------------------------------------------------------------------
# Feature 3: parsing-gap helper (suggestions only, never applied automatically)
# ---------------------------------------------------------------------------
def suggest_gap_regex(conn, max_lines: int = 10) -> list[dict]:
    gaps = database.get_gaps(conn)[:max_lines]
    if not gaps:
        return []
    redactor = _redactor_for(conn)
    numbered = [f"{i}: {redactor.redact(g['raw_line'])}" for i, g in enumerate(gaps)]
    prompt = (
        "These log lines could not be parsed by a tool that understands classic syslog "
        "auth.log and NCSA combined access.log. For each line, guess the log format and "
        "suggest one Python regular expression with named groups that would parse lines "
        "like it. IPs/users are replaced by tokens; write generic patterns, not the tokens. "
        'Reply as JSON: {"suggestions": [{"line": 0, "likely_format": "...", '
        '"regex": "...", "explanation": "..."}]}\n\n' + "\n".join(numbered))

    data = _ask(prompt, "gap_regex_helper")
    if not data or not isinstance(data.get("suggestions"), list):
        return []
    out = []
    for s in data["suggestions"]:
        if not isinstance(s, dict) or not isinstance(s.get("line"), int) \
                or not 0 <= s["line"] < len(gaps):
            continue
        gap = gaps[s["line"]]
        regex = str(s.get("regex", ""))
        try:
            matches = bool(re.search(regex, redactor.redact(gap["raw_line"])))
            valid = True
        except re.error:
            matches, valid = False, False
        out.append({"source_file": gap["source_file"], "line_number": gap["line_number"],
                    "raw_line": gap["raw_line"],
                    "likely_format": str(s.get("likely_format", ""))[:100],
                    "regex": regex, "regex_compiles": valid, "matches_sample": matches,
                    "explanation": redactor.unredact(str(s.get("explanation", ""))[:400])})
    return out
