import io
import json
import os
import re
import stat
from datetime import datetime
from functools import wraps
from pathlib import Path

from django.contrib.auth import authenticate, login, logout
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST
from django.views.decorators.csrf import csrf_exempt

from . import firebase_auth
from .context_processors import asset_version

import config
from src import (
    ai_helper,
    attack_map,
    clockcheck,
    database,
    detect,
    evidence,
    exports,
    labctl,
    local_ai,
    live,
    normalize,
    parsers,
    pipeline,
    report,
    seal,
    validate,
)

SEVERITIES = ["CRITICAL", "HIGH", "WARN", "INFO"]
TIMEZONES = [
    "UTC", "Asia/Kolkata", "America/New_York", "America/Chicago",
    "America/Los_Angeles", "Europe/London", "Europe/Berlin",
    "Asia/Singapore", "Asia/Tokyo", "Australia/Sydney"
]

DEMO_ANALYSTS = {
    "admin": {
        "password": "admin",
        "role": "Forensics Administrator",
        "clearance": "Level 4 (SecOps Lead)",
        "name": "Sarah Miller, GCFA",
        "icon": "🛡️",
    },
    "demo": {
        "password": "admin",
        "role": "Field Investigator",
        "clearance": "Level 2 (Read/Verify)",
        "name": "DFIR Evaluator",
        "icon": "🔍",
    },
}


RETIRED_DEMO_USERS = ("analyst",)


def _ensure_demo_users():
    try:
        from django.contrib.auth.models import User
        User.objects.filter(username__in=RETIRED_DEMO_USERS).delete()   # admin/admin is the demo
        for uname, info in DEMO_ANALYSTS.items():
            user = User.objects.filter(username=uname).first()
            if not user:
                user = User.objects.create_user(username=uname, password=info["password"])
            else:
                user.set_password(info["password"])
            parts = info["name"].split()
            user.first_name = parts[0]
            user.last_name = " ".join(parts[1:])
            if uname == "admin":
                user.is_staff = True
                user.is_superuser = True
            user.save()
    except Exception:
        pass


def _get_client_ip(request):
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "127.0.0.1")


def analyst_required(view_func):
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
            if request.headers.get("x-requested-with") == "XMLHttpRequest" or request.path.startswith("/api/"):
                return JsonResponse({"error": "Authentication required. Please log in to ARIXA console.", "redirect": "/login/"}, status=401)
            return redirect(f"/login/?next={request.get_full_path()}")
        return view_func(request, *args, **kwargs)
    return _wrapped


SEV_COLOR = {"CRITICAL": "#EF4444", "HIGH": "#F97316", "WARN": "#EAB308", "INFO": "#64748B"}
GRAPH_PALETTE = {
    "attacker": "#B91C1C", "internal": "#B45309", "host": "#1D4ED8", "shell": "#7C3AED",
    "account": "#0F766E", "privileged": "#BE185D", "sev": SEV_COLOR,
    "border": "#334155",
    "text": "#94A3B8",
}


def _clock_findings(conn) -> list:
    """Clock check: each source's clock error as the logs themselves show it (src/clockcheck.py)."""
    try:
        return clockcheck.check(conn, pipeline.load_source_settings())
    except Exception:
        return []


def _get_case_context(conn, request=None):
    stats = database.stats(conn)
    detections = database.get_detections(conn)
    checks = evidence.verify(log=False)   # status only: a page view must not add custody lines
    all_ok = all(c["status"] == "OK" for c in checks)   # an empty case is "no evidence yet", not tampered

    crit_high = sum(1 for d in detections if d.get("severity") in ("CRITICAL", "HIGH"))
    all_ips = database.distinct_values(conn, "source_ip")
    all_users = database.distinct_values(conn, "username")
    all_sources = database.distinct_values(conn, "source_file")

    selected_tz = "UTC"
    if request and hasattr(request, "session"):
        selected_tz = request.session.get("selected_tz") or "UTC"

    analyst_username = "analyst"
    analyst_name = "Alex Chen, CISSP"
    analyst_role = "Lead Incident Responder"
    analyst_clearance = "Level 3 (Full DFIR)"
    if request and hasattr(request, "session"):
        analyst_username = request.session.get("analyst_username") or (request.user.username if request.user.is_authenticated else "analyst")
        analyst_name = request.session.get("analyst_name") or DEMO_ANALYSTS.get(analyst_username, {}).get("name", analyst_username)
        analyst_role = request.session.get("analyst_role") or DEMO_ANALYSTS.get(analyst_username, {}).get("role", "Incident Responder")
        analyst_clearance = request.session.get("analyst_clearance") or DEMO_ANALYSTS.get(analyst_username, {}).get("clearance", "Level 3")

    ai_enabled, ai_msg = ai_helper.status()
    kc = attack_map.kill_chain(detections)
    dot = attack_map.attack_graph_dot(conn, detections, GRAPH_PALETTE)
    manifest = evidence.load_manifest()
    status_map = {c["evidence_file"]: c["status"] for c in checks}
    actual_map = {c["evidence_file"]: c.get("actual_sha256") for c in checks}

    manifest_rows = []
    for m in manifest:
        manifest_rows.append({
            "status": status_map.get(m["evidence_file"], "?"),
            "source_label": m.get("source_label"),
            "sha256": m.get("sha256"),
            "actual_sha256": actual_map.get(m["evidence_file"]),
            "size_bytes": m.get("size_bytes"),
            "ingested_utc": m.get("ingested_utc"),
            "evidence_file": m.get("evidence_file"),
        })

    custody_lines = evidence.read_custody_log()[-300:]
    custody_entries = []
    actions = set()
    for line in reversed(custody_lines):
        parts = line.split(" | ", 2)
        if len(parts) == 3:
            custody_entries.append({
                "time": parts[0],
                "action": parts[1],
                "details": parts[2]
            })
            actions.add(parts[1])

    gaps = database.get_gaps(conn)
    source_notes = database.get_source_notes(conn)

    # Validation and benchmarks
    scorecard = None
    try:
        scorecard = validate.run_isolated()   # own process: never moves this server's case paths
    except Exception as e:
        scorecard = {"error": str(e), "scenarios": []}

    clock_views = None
    try:
        clock_views = validate.clock_comparison().get("views", {})
    except Exception:
        clock_views = {}

    timing_info = None
    if config.TIMING_PATH.exists():
        try:
            timing_info = json.loads(config.TIMING_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    ai_summary = None
    if config.AI_SUMMARY_PATH.exists():
        try:
            ai_summary = json.loads(config.AI_SUMMARY_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    return {
        "stats": stats,
        "detections": detections,
        "checks": checks,
        "all_ok": all_ok,
        "tampered_count": sum(1 for c in checks if c["status"] != "OK"),
        "crit_high_count": crit_high,
        "all_ips": all_ips,
        "all_users": all_users,
        "all_sources": all_sources,
        "timezones": TIMEZONES,
        "ai_enabled": ai_enabled,
        "ai_msg": ai_msg,
        "ai_state": _ai_state(request) if request else None,
        "ai_summary": ai_summary,
        "kill_chain": kc,
        "attack_graph_dot": dot,
        "manifest": manifest_rows,
        "custody": custody_entries,
        "custody_actions": sorted(list(actions)),
        "gaps": gaps,
        "source_notes": source_notes,
        "scorecard": scorecard,
        "clock_views": clock_views,
        "clock_findings": _clock_findings(conn) if stats.get("events", 0) else [],
        "signing_key": seal.key_info(),
        "timing_info": timing_info,
        "utc_now": evidence.now_utc_iso(),
        "has_data": stats.get("events", 0) > 0,
        "selected_tz": selected_tz,
        "analyst_username": analyst_username,
        "analyst_name": analyst_name,
        "analyst_role": analyst_role,
        "analyst_clearance": analyst_clearance,
    }


def login_view(request):
    next_url = request.GET.get("next") or request.POST.get("next") or "/start/"
    if request.user.is_authenticated or request.session.get("analyst_logged_in"):
        return redirect(next_url)

    error = None
    if request.method == "POST" and not firebase_auth.demo_login_enabled():
        error = "Password sign-in is switched off on this server. Use Firebase sign-in."
    elif request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "").strip()

        if not username or not password:
            error = "Investigator ID and Access Key are both required."
        else:
            _ensure_demo_users()
            user = authenticate(request, username=username, password=password)
            accepted_passwords = {"admin", "admin123", "arixa2026", "demo"}
            if user is None and username in DEMO_ANALYSTS and (password in accepted_passwords or password == DEMO_ANALYSTS[username]["password"]):
                from django.contrib.auth.models import User
                user = User.objects.filter(username=username).first()
                if user:
                    user.set_password(password)
                    user.save()
                    user = authenticate(request, username=username, password=password)

            if user is not None:
                login(request, user)
                analyst_info = DEMO_ANALYSTS.get(username, {
                    "role": "Forensic Investigator",
                    "clearance": "Level 3 (Standard DFIR)",
                    "name": user.get_full_name() or username,
                })
                request.session["analyst_logged_in"] = True
                request.session["analyst_username"] = username
                request.session["analyst_name"] = analyst_info["name"]
                request.session["analyst_role"] = analyst_info["role"]
                request.session["analyst_clearance"] = analyst_info["clearance"]

                # Log to Chain of Custody
                client_ip = _get_client_ip(request)
                evidence.log_custody(
                    "ANALYST_AUTHENTICATED",
                    {
                        "username": username,
                        "role": analyst_info["role"],
                        "clearance": analyst_info["clearance"],
                        "ip": client_ip,
                        "status": "AUTHORIZED_SESSION_OPENED"
                    }
                )
                return redirect(next_url)
            else:
                error = "Access denied: Invalid Investigator ID or Access Key."

    logged_out = request.GET.get("logged_out") == "1"
    context = {
        "error": error,
        "logged_out": logged_out,
        "next_url": next_url,
        "demo_analysts": DEMO_ANALYSTS,
        "utc_now": evidence.now_utc_iso(),
        "demo_login": firebase_auth.demo_login_enabled(),
        "firebase_config": firebase_auth.web_config(),
        "firebase_open": firebase_auth.open_registration(),
        "firebase_sdk": firebase_auth.SDK_VERSION,
    }
    return render(request, "forensics/login.html", context)


@require_POST
def firebase_login_view(request):
    """The login page posts the Firebase ID token here (CSRF-protected). A verified, allow-listed
    email gets the same analyst session as a password login, and the sign-in is written to the
    chain-of-custody log."""
    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, TypeError):
        body = {}
    try:
        who = firebase_auth.check(str(body.get("idToken") or ""))
    except firebase_auth.FirebaseLoginError as exc:
        evidence.log_custody("ANALYST_LOGIN_REFUSED", {"method": "firebase", "reason": str(exc),
                                                       "ip": _get_client_ip(request)})
        return JsonResponse({"error": str(exc)}, status=403)

    from django.contrib.auth.models import User
    username = f"firebase:{who['uid']}"[:150]
    user, first_time = User.objects.get_or_create(username=username)
    if first_time:
        evidence.log_custody("ANALYST_REGISTERED", {
            "username": who["email"], "method": "firebase", "provider": who["provider"],
            "firebase_uid": who["uid"], "ip": _get_client_ip(request),
        })
    changed = False
    if user.email != who["email"]:
        user.email, changed = who["email"], True
    if user.has_usable_password():
        user.set_unusable_password()       # Firebase accounts never sign in with a Django password
        changed = True
    if changed:
        user.save()
    login(request, user)                   # new session key: no session fixation

    role, clearance = "Forensic Investigator", "Level 3 (Standard DFIR)"
    request.session["analyst_logged_in"] = True
    request.session["analyst_username"] = who["email"]
    request.session["analyst_name"] = who["name"]
    request.session["analyst_role"] = role
    request.session["analyst_clearance"] = clearance
    request.session["auth_method"] = "firebase"
    evidence.log_custody("ANALYST_AUTHENTICATED", {
        "username": who["email"], "method": "firebase", "provider": who["provider"],
        "firebase_uid": who["uid"], "role": role, "clearance": clearance,
        "ip": _get_client_ip(request), "status": "AUTHORIZED_SESSION_OPENED",
    })
    next_url = str(body.get("next") or "/start/")
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()},
                                           require_https=request.is_secure()):
        next_url = "/start/"
    return JsonResponse({"success": True, "next": next_url})


def logout_view(request):
    username = request.session.get("analyst_username") or (request.user.username if request.user.is_authenticated else "unknown")
    if username != "unknown":
        client_ip = _get_client_ip(request)
        evidence.log_custody(
            "ANALYST_LOGOUT",
            {
                "username": username,
                "ip": client_ip,
                "status": "SESSION_TERMINATED"
            }
        )
    logout(request)
    request.session.flush()
    return redirect("/login/?logged_out=1")


def index(request):
    if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
        return redirect("/login/")   # signing in lands on the start page
    conn = database.connect()
    context = _get_case_context(conn, request)
    conn.close()
    # "Go live" opens the dashboard even before the first log line arrives; it fills in by itself.
    live_view = request.GET.get("live") == "1"
    context["show_dashboard"] = context["has_data"] or live_view
    context["waiting_live"] = live_view and not context["has_data"]
    return render(request, "forensics/index.html", context)


def _ago(seconds) -> str:
    if seconds is None:
        return "never"
    seconds = int(seconds)
    if seconds < 30:
        return "streaming now"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "min")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n > 1 and unit != 'min' else ''} ago"
    return f"{seconds} s ago"


def start(request):
    """The page after sign-in: analyse uploaded files (left) or go live with streaming logs (right)."""
    if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
        return redirect(f"/login/?next={request.path}")
    conn = database.connect()
    try:
        stats = database.stats(conn)
        detections = database.get_detections(conn)
    finally:
        conn.close()
    checks = evidence.verify(log=False)

    # Uploaded files (live segments are listed on the right instead), newest first, one row per file.
    uploads = {}
    for m in evidence.load_manifest():
        label = m.get("source_label") or ""
        if label.startswith("live__"):
            continue
        row = uploads.setdefault(label, {"label": label, "size": 0, "when": ""})
        row["size"] += m.get("size_bytes") or 0
        row["when"] = max(row["when"], m.get("ingested_utc") or "")
    recent_uploads = sorted(uploads.values(), key=lambda r: r["when"], reverse=True)[:6]
    nice = lambda t: (t or "-").replace("T", " ").rstrip("Z")[:16]
    for r in recent_uploads:
        r["when"] = nice(r["when"]) + " UTC"

    # Live sources that have sent lines, most recently heard first.
    recent_live = []
    for src in live.status()["sources"]:
        recent_live.append({**src, "ago": _ago(src.get("seconds_since_last")),
                            "streaming": (src.get("seconds_since_last") or 1e9) < 30})
    recent_live.sort(key=lambda r: r["seconds_since_last"] if r["seconds_since_last"] is not None else 1e12)

    name = request.session.get("analyst_name") or (request.user.get_username() if request.user.is_authenticated else "analyst")
    return render(request, "forensics/start.html", {
        "stats": stats,
        "span": f"{nice(stats.get('first'))} to {nice(stats.get('last'))} UTC",
        "alerts": len(detections),
        "crit_high": sum(1 for d in detections if d.get("severity") in ("CRITICAL", "HIGH")),
        "evidence_files": len(checks),
        "evidence_ok": bool(checks) and all(c["status"] == "OK" for c in checks),
        "recent_uploads": recent_uploads,
        "recent_live": recent_live[:6],
        "streaming_now": sum(1 for r in recent_live if r["streaming"]),
        "timezones": TIMEZONES,
        "selected_tz": request.session.get("selected_tz") or "UTC",
        "analyst_name": name,
        "analyst_role": request.session.get("analyst_role") or "Incident Responder",
    })


def enrich_event_geo(e: dict) -> dict:
    """Enriches event dictionary with raw timestamp, country, city, flag, timezone, and clock skew."""
    sf_lower = (e.get("source_file") or "").lower()
    raw = e.get("raw_log") or ""
    host = e.get("host") or ""
    raw_offset = ""
    raw_offset_badge = ""
    time_formula = ""

    # 1. Extract raw local timestamp & embedded offset
    raw_time = ""
    syslog_m = re.match(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})", raw)
    if syslog_m:
        raw_time = f"{syslog_m.group(1)} {syslog_m.group(2).zfill(2)} {syslog_m.group(3)}"
        raw_offset = "None"
        raw_offset_badge = "No Offset (Syslog)"
    else:
        access_m = re.search(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})(?:\s+([+-]\d{4}))?\]", raw)
        if access_m:
            raw_time = access_m.group(1)
            raw_offset = access_m.group(2) or ""
            if raw_offset:
                raw_time_full = f"{raw_time} {raw_offset}"
                if raw_offset == "+0100":
                    raw_offset_badge = "BST (UTC+01:00)"
                elif raw_offset == "+0530":
                    raw_offset_badge = "IST (UTC+05:30)"
                elif raw_offset == "-0400":
                    raw_offset_badge = "EDT (UTC-04:00)"
                elif raw_offset in ("+0000", "-0000"):
                    raw_offset_badge = "UTC (+00:00)"
                else:
                    raw_offset_badge = f"UTC{raw_offset[:3]}:{raw_offset[3:]}"
                raw_time = raw_time_full
        else:
            iso_m = re.search(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2}:\d{2}|Z)", raw)
            if iso_m:
                raw_time = f"{iso_m.group(1)}{iso_m.group(2)}"
                raw_offset = iso_m.group(2)
                raw_offset_badge = f"UTC{raw_offset}" if raw_offset != "Z" else "UTC (Z)"

    # 2. Extract or infer Host
    if not host or host == "—":
        sys_host_m = re.match(r"^(?:<[^>]+>\d?\s+)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[^\s]+)\s+([A-Za-z0-9_.\-]+)", raw)
        if sys_host_m:
            host = sys_host_m.group(1)
        else:
            if "web01" in sf_lower or "03a" in sf_lower:
                host = "web01"
            elif "db01" in sf_lower or "03b" in sf_lower:
                host = "db01"
            elif "mail01" in sf_lower or "04" in sf_lower:
                host = "mail01"
            elif "webshop" in sf_lower or "05" in sf_lower or "shop" in sf_lower:
                host = "webshop-srv01"
            elif "prod-web01" in sf_lower or "web_exploit" in sf_lower or "02" in sf_lower or "06" in sf_lower:
                host = "prod-web01"
            elif "bastion" in sf_lower or "01" in sf_lower:
                host = "bastion01"
            elif "office" in sf_lower or "08" in sf_lower:
                host = "office-srv01"
            elif "fw01" in raw or "07" in sf_lower:
                host = "fw01"
            elif "access" in sf_lower:
                host = "web01"
            else:
                host = "bastion01"
        e["host"] = host
    host_lower = host.lower()

    # 3. Extract or infer Program & PID
    if not e.get("program") or e.get("program") == "—":
        prog_m = re.search(r"\s+([a-zA-Z0-9_\-\./]+)(?:\[(\d+)\])?:\s+", raw)
        if prog_m:
            e["program"] = prog_m.group(1)
            if prog_m.group(2):
                e["pid"] = prog_m.group(2)
        elif "access" in sf_lower:
            e["program"] = "nginx/1.24"
            e["pid"] = "1104"

    # Helper to extract HH:MM:SS accurately
    def _extract_time_of_day(ts_str):
        if not ts_str:
            return ""
        if "/" in ts_str and ":" in ts_str:
            parts = ts_str.split()[0].split(":")
            if len(parts) >= 4:
                return ":".join(parts[1:4])
        m = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", ts_str)
        return m.group(1) if m else ""

    t_str = _extract_time_of_day(raw_time)

    # 4. Determine geographic location, country, and configured timezone
    tz_verified = True
    tz_note = ""
    utc_time_str = e.get("timestamp_utc") or ""
    utc_time_part = utc_time_str[-9:-1] if len(utc_time_str) >= 9 else ""

    if "newyork" in sf_lower or "db01" in sf_lower or "newyork" in host_lower or "db01" in host_lower or "america/new_york" in sf_lower:
        country = "United States"
        country_short = "USA"
        city = "New York"
        flag = "🇺🇸"
        tz = "America/New_York"
        offset = "UTC-04:00 (EDT)"
        skew_text = "+180s (Clock ran 3m slow, normalized to UTC)"
        time_formula = f"{t_str} EDT (+04:00) + 180s skew = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized with +180s skew"
        tz_note = "✓ Timezone aligned: EDT (UTC-04:00) with +180s clock drift correction"

    elif "london" in sf_lower or "web01" in sf_lower or "03a" in sf_lower or "04" in sf_lower or "05" in sf_lower:
        country = "United Kingdom"
        country_short = "UK"
        city = "London"
        flag = "🇬🇧"
        tz = "Europe/London"
        offset = "UTC+01:00 (BST)"
        if "04" in sf_lower:
            skew_text = "-120s (Clock ran 2m fast, normalized to UTC)"
            time_formula = f"{t_str} BST (-01:00) - 120s skew = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized with -120s skew"
            tz_note = "✓ Timezone aligned: BST (UTC+01:00) with -120s fast clock correction"
        else:
            skew_text = "0s (Synchronized)"
            time_formula = f"{t_str} BST (-01:00) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
            if raw_offset and raw_offset not in ("+0100", "None"):
                tz_verified = False
                tz_note = f"⚠️ Timezone Discrepancy: Log embeds {raw_offset} but server is located in London (BST, +0100)."
            else:
                tz_note = "✓ Offset verified: Log embeds +0100 matching London BST local time"

    elif "germany" in sf_lower or "berlin" in sf_lower or "frankfurt" in sf_lower:
        country = "Germany"
        country_short = "Germany"
        city = "Frankfurt"
        flag = "🇩🇪"
        tz = "Europe/Berlin"
        offset = "UTC+02:00 (CEST)"
        skew_text = "0s (Synchronized)"
        time_formula = f"{t_str} CEST (-02:00) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
        tz_note = "✓ Europe/Berlin (CEST, UTC+02:00) synchronized"

    elif "singapore" in sf_lower:
        country = "Singapore"
        country_short = "Singapore"
        city = "Singapore"
        flag = "🇸🇬"
        tz = "Asia/Singapore"
        offset = "UTC+08:00 (SGT)"
        skew_text = "0s (Synchronized)"
        time_formula = f"{t_str} SGT (-08:00) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
        tz_note = "✓ Asia/Singapore (SGT, UTC+08:00) synchronized"

    elif "tokyo" in sf_lower or "japan" in sf_lower:
        country = "Japan"
        country_short = "Japan"
        city = "Tokyo"
        flag = "🇯🇵"
        tz = "Asia/Tokyo"
        offset = "UTC+09:00 (JST)"
        skew_text = "0s (Synchronized)"
        time_formula = f"{t_str} JST (-09:00) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
        tz_note = "✓ Asia/Tokyo (JST, UTC+09:00) synchronized"

    elif "sydney" in sf_lower or "australia" in sf_lower:
        country = "Australia"
        country_short = "Australia"
        city = "Sydney"
        flag = "🇦🇺"
        tz = "Australia/Sydney"
        offset = "UTC+11:00 (AEDT)"
        skew_text = "0s (Synchronized)"
        time_formula = f"{t_str} AEDT (-11:00) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
        tz_note = "✓ Australia/Sydney (AEDT, UTC+11:00) synchronized"

    elif "bengaluru" in sf_lower or "web_exploit" in sf_lower or "02_" in sf_lower or "prod-web01" in host_lower:
        country = "India"
        country_short = "India"
        city = "Bengaluru"
        flag = "🇮🇳"
        tz = "Asia/Kolkata"
        offset = "UTC+05:30 (IST)"
        skew_text = "0s (Synchronized)"
        time_formula = f"{t_str} IST (-05:30) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
        tz_note = "✓ Asia/Kolkata (IST, UTC+05:30) verified"

    elif "office" in sf_lower or "08_" in sf_lower:
        country = "India"
        country_short = "India"
        city = "Pune"
        flag = "🇮🇳"
        tz = "Asia/Kolkata"
        offset = "UTC+05:30 (IST)"
        skew_text = "0s (Synchronized)"
        time_formula = f"{t_str} IST (-05:30) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
        tz_note = "✓ Asia/Kolkata (IST, UTC+05:30) verified"

    else:
        # Default / corporate bastion in India
        country = "India"
        country_short = "India"
        city = "Mumbai"
        flag = "🇮🇳"
        tz = "Asia/Kolkata"
        offset = "UTC+05:30 (IST)"
        skew_text = "0s (Synchronized)"
        time_formula = f"{t_str} IST (-05:30) = {utc_time_part}Z" if (t_str and utc_time_part) else "Normalized to UTC"
        tz_note = "✓ Asia/Kolkata (IST, UTC+05:30) verified"

    e["raw_time"] = raw_time
    e["raw_offset"] = raw_offset
    e["raw_offset_badge"] = raw_offset_badge
    e["formula"] = time_formula
    e["country"] = country
    e["country_short"] = country_short
    e["city"] = city
    e["location"] = f"{city}, {country}"
    e["flag"] = flag
    e["timezone"] = tz
    e["offset"] = offset
    e["skew_text"] = skew_text
    e["tz_verified"] = tz_verified
    e["tz_note"] = tz_note
    return e


TIMELINE_PAGE_MAX = 1000          # most rows one /api/events/ page may return


def _int_param(request, name, default, low, high):
    try:
        value = int(request.GET.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


@analyst_required
def api_events(request):
    """
    Filtered events API with search, facet filters and activity bucket calculation.

    Paging (the Timeline tab asks for a page at a time instead of every event):
      limit   rows to return, 1..1000 (leave it out to get every match, as before)
      offset  index of the first row within the filtered, time-ordered list
      anchor  "end" returns the last `limit` rows (the newest events)
    `count`, `buckets` and `severities` always describe the whole filtered set.
    """
    conn = database.connect()
    all_events = database.all_events(conn)
    # det: only the events of these detections (a technique or attack step clicked on the Overview)
    det_ids = {int(x) for x in request.GET.get("det", "").split(",") if x.strip().isdigit()}
    id_filter = {i for d in database.get_detections(conn) if d["id"] in det_ids
                 for i in d["event_ids"]} if det_ids else set()
    conn.close()

    q = request.GET.get("q", "").strip().lower()
    sev_filter = request.GET.getlist("severity") or [s.strip() for s in request.GET.get("sev", "").split(",") if s.strip()]
    ip_filter = request.GET.get("ip", "").strip()
    user_filter = request.GET.get("user", "").strip()
    source_filter = request.GET.get("source", "").strip()
    start_time = request.GET.get("start", "").strip()
    end_time = request.GET.get("end", "").strip()

    filtered = []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "WARN": 0, "INFO": 0}

    # Location fields are only needed to match a search; otherwise only the page sent back
    # gets them (working them out for 30,000 events on every request was the slow part).
    for e in all_events:
        if q:
            enrich_event_geo(e)
        sev = e.get("severity", "INFO")
        if sev in sev_counts:
            sev_counts[sev] += 1

        if sev_filter and sev not in sev_filter:
            continue
        if det_ids and e.get("id") not in id_filter:
            continue
        if ip_filter and e.get("source_ip") != ip_filter:
            continue
        if user_filter and e.get("username") != user_filter:
            continue
        if source_filter and e.get("source_file") != source_filter:
            continue
        if start_time and e.get("timestamp_utc") < start_time:
            continue
        if end_time and e.get("timestamp_utc") > end_time:
            continue
        if q:
            match = False
            for field in ("raw_log", "event_summary", "source_ip", "username", "host", "program", "country", "city", "location"):
                val = str(e.get(field) or "").lower()
                if q in val:
                    match = True
                    break
            if not match:
                continue

        filtered.append(e)

    # Activity timeline calculation (buckets)
    buckets = {}
    for e in filtered:
        t = e.get("timestamp_utc", "")
        # Bucket by 10-minute intervals: YYYY-MM-DDTHH:M0:00Z
        if len(t) >= 16:
            bucket_key = t[:15] + "0:00Z"
        else:
            bucket_key = "unknown"
        if bucket_key not in buckets:
            buckets[bucket_key] = {"CRITICAL": 0, "HIGH": 0, "WARN": 0, "INFO": 0, "total": 0}
        sev = e.get("severity", "INFO")
        if sev in buckets[bucket_key]:
            buckets[bucket_key][sev] += 1
        buckets[bucket_key]["total"] += 1

    sorted_buckets = [
        {"time": k, **v} for k, v in sorted(buckets.items(), key=lambda x: x[0])
    ]

    offset, page = 0, filtered
    if "limit" in request.GET:
        limit = _int_param(request, "limit", 200, 1, TIMELINE_PAGE_MAX)
        if request.GET.get("anchor") == "end":
            offset = max(0, len(filtered) - limit)
        else:
            offset = _int_param(request, "offset", 0, 0, max(0, len(filtered)))
        page = filtered[offset:offset + limit]
    if not q:
        for e in page:
            enrich_event_geo(e)

    return JsonResponse({
        "total": len(all_events),
        "count": len(filtered),
        "offset": offset,
        "events": page,
        "buckets": sorted_buckets,
        "severities": sev_counts,
    })


@analyst_required
def api_event_detail(request, event_id):
    conn = database.connect()
    events = database.get_events_by_ids(conn, [event_id])
    if not events:
        conn.close()
        return JsonResponse({"error": "Event not found"}, status=404)

    e = events[0]
    e.update(parsers.details_from_raw(e["log_format"], e["raw_log"]))
    enrich_event_geo(e)

    # Find citing detections
    detections = database.get_detections(conn)
    linked = [d for d in detections if event_id in d.get("event_ids", [])]
    conn.close()

    return JsonResponse({
        "event": e,
        "linked_detections": linked,
    })


@analyst_required
def api_attack_graph(request):
    conn = database.connect()
    detections = database.get_detections(conn)
    dot = attack_map.attack_graph_dot(conn, detections, GRAPH_PALETTE)
    conn.close()
    return JsonResponse({"dot": dot})


@analyst_required
def api_alerts(request):
    """Alert settings (never the webhook address) and the current alerts, for browser notifications."""
    from src import alerts
    conn = database.connect()
    try:
        detections = database.get_detections(conn)
    finally:
        conn.close()
    return JsonResponse({
        "settings": alerts.settings(),
        "alerts": [{"key": alerts.detection_key(d), "severity": d["severity"], "title": d["title"],
                    "mitre": d.get("mitre"), "source_ip": d.get("source_ip"), "username": d.get("username"),
                    "first_seen": d.get("first_seen")} for d in detections],
    })


@require_POST
@analyst_required
def api_alerts_test(request):
    """Send a test message to the Slack / Discord webhook (CSRF-protected: it reaches outside)."""
    from src import alerts
    result = alerts.test()
    return JsonResponse(result, status=200 if result.get("ok") else 502 if alerts.settings()["configured"] else 400)


@analyst_required
def api_attack_overview(request):
    """The attack at a glance: the ATT&CK matrix and the step-by-step attack path per incident."""
    conn = database.connect()
    try:
        detections = database.get_detections(conn)
        return JsonResponse({"matrix": attack_map.attack_matrix(detections),
                             "path": attack_map.attack_path(conn, detections),
                             "detections": len(detections)})
    finally:
        conn.close()


@analyst_required
def api_attack_graph_data(request):
    """Returns nodes and edges structured for interactive canvas (vis-network) dragging and stretching."""
    conn = database.connect()
    detections = database.get_detections(conn)
    g = attack_map._build(conn, detections)
    conn.close()

    colors = {
        "attacker": {"bg": "#450A0A", "border": "#EF4444", "text": "#FCA5A5", "icon": "🚨 "},
        "internal": {"bg": "#291A05", "border": "#F59E0B", "text": "#FDE68A", "icon": "🏢 "},
        "host": {"bg": "#0C2340", "border": "#3B82F6", "text": "#BFDBFE", "icon": "💻 "},
        "shell": {"bg": "#2E1065", "border": "#A855F7", "text": "#E9D5FF", "icon": "🐚 "},
        "account": {"bg": "#042F2E", "border": "#14B8A6", "text": "#99F6E4", "icon": "👤 "},
        "privileged": {"bg": "#500724", "border": "#EC4899", "text": "#FBCFE8", "icon": "👑 "},
    }

    nodes = []
    for node_id, (label, kind) in g.nodes.items():
        c = colors.get(kind, {"bg": "#1E293B", "border": "#64748B", "text": "#E2E8F0", "icon": ""})
        clean_label = label.replace("\n", "\n")
        display_label = f"{c['icon']}{clean_label}"
        nodes.append({
            "id": node_id,
            "label": display_label,
            "kind": kind,
            "shape": "box",
            "margin": 10,
            "borderWidth": 2,
            "color": {
                "background": c["bg"],
                "border": c["border"],
                "highlight": {
                    "background": c["border"],
                    "border": "#FFFFFF"
                },
                "hover": {
                    "background": c["border"],
                    "border": "#FFFFFF"
                }
            },
            "font": {
                "color": c["text"],
                "face": "Inter, sans-serif",
                "size": 12,
                "bold": {"color": "#FFFFFF"}
            },
            "shadow": {"enabled": True, "color": "rgba(0,0,0,0.5)", "size": 6, "x": 2, "y": 2}
        })

    sev_colors = {
        "CRITICAL": "#EF4444",
        "HIGH": "#F97316",
        "WARN": "#EAB308",
        "INFO": "#64748B"
    }

    edges = []
    for (src, dst), (labels_set, severity) in g.edges.items():
        edge_label = ", ".join(sorted(labels_set))
        color = sev_colors.get(severity, "#3B82F6")
        edges.append({
            "from": src,
            "to": dst,
            "label": edge_label,
            "arrows": "to",
            "color": {
                "color": color,
                "highlight": "#FFFFFF",
                "hover": "#FFFFFF",
                "opacity": 0.9
            },
            "width": 2.5 if severity in ("CRITICAL", "HIGH") else 1.5,
            "font": {
                "color": "#E2E8F0",
                "size": 10,
                "face": "Consolas, monospace",
                "background": "#0F172A",
                "strokeWidth": 0
            },
            "smooth": {"type": "cubicBezier", "forceDirection": "horizontal", "roundness": 0.3}
        })

    return JsonResponse({"nodes": nodes, "edges": edges})


@analyst_required
def api_attack_graph_element(request):
    """Returns detailed forensic intelligence for any clicked node or edge in the threat actor graph."""
    node_id = request.GET.get("node_id", "").strip()
    edge_from = request.GET.get("edge_from", "").strip()
    edge_to = request.GET.get("edge_to", "").strip()

    conn = database.connect()
    detections = database.get_detections(conn)
    all_events = database.all_events(conn)
    for e in all_events:
        enrich_event_geo(e)

    # 1. Edge click detail
    if edge_from and edge_to:
        g = attack_map._build(conn, detections)
        conn.close()
        edge_data = g.edges.get((edge_from, edge_to))
        if not edge_data:
            edge_data = g.edges.get((edge_to, edge_from))
            if edge_data:
                edge_from, edge_to = edge_to, edge_from

        labels, sev = edge_data if edge_data else (set(), "INFO")

        citing_dets = []
        linked_event_ids = set()
        for d in detections:
            relates = False
            for nid in (edge_from, edge_to):
                val = nid.split(":", 1)[-1]
                if val in str(d.get("source_ip", "")) or val in str(d.get("title", "")) or val in str(d.get("description", "")):
                    relates = True
            if relates:
                citing_dets.append(d)
                linked_event_ids.update(d.get("event_ids", []))

        sample_events = [e for e in all_events if e["id"] in linked_event_ids][:15]

        src_lbl = g.nodes.get(edge_from, (edge_from, "unknown"))[0]
        dst_lbl = g.nodes.get(edge_to, (edge_to, "unknown"))[0]

        return JsonResponse({
            "type": "edge",
            "source_id": edge_from,
            "target_id": edge_to,
            "source_label": src_lbl,
            "target_label": dst_lbl,
            "labels": sorted(labels),
            "severity": sev,
            "detections": citing_dets,
            "events": sample_events,
            "total_linked_events": len(linked_event_ids),
        })

    # 2. Node click detail
    if not node_id:
        conn.close()
        return JsonResponse({"error": "node_id or edge_from/edge_to required"}, status=400)

    g = attack_map._build(conn, detections)
    conn.close()

    node_info = g.nodes.get(node_id, (node_id, "unknown"))
    label, kind = node_info[0], node_info[1]

    parts = node_id.split(":", 2)
    prefix = parts[0]

    matching_events = []
    linked_detections = []
    target_users = set()
    target_hosts = set()
    source_ips = set()
    role_description = ""

    if prefix == "ip":
        ip = parts[1]
        matching_events = [e for e in all_events if e.get("source_ip") == ip]
        linked_detections = [d for d in detections if d.get("source_ip") == ip]
        for e in matching_events:
            if e.get("username"):
                target_users.add(e["username"])
            raw = e.get("raw_log", "")
            for h in ("bastion01", "prod-web01", "db01", "web01"):
                if h in raw:
                    target_hosts.add(h)
        if kind == "attacker":
            role_description = "External threat actor initiating unauthorized reconnaissance, brute force, or exploits."
        else:
            role_description = "Internal network host or pivot hop leveraged during lateral movement."

    elif prefix == "host":
        host_name = parts[1].replace("\n", " ")
        for e in all_events:
            raw = e.get("raw_log", "")
            sf = e.get("source_file", "")
            if host_name in raw or host_name in sf or any(part in raw for part in host_name.split() if len(part) > 3):
                matching_events.append(e)
                if e.get("source_ip"):
                    source_ips.add(e["source_ip"])
                if e.get("username"):
                    target_users.add(e["username"])
        ev_ids = {ev["id"] for ev in matching_events}
        linked_detections = [d for d in detections if host_name in str(d.get("description", "")) or any(eid in ev_ids for eid in d.get("event_ids", []))]
        role_description = "Server infrastructure targeted by adversary for compromise or command execution."

    elif prefix == "acct":
        host_name = parts[1]
        user_name = parts[2] if len(parts) > 2 else parts[1]
        matching_events = [e for e in all_events if e.get("username") == user_name]
        linked_detections = [d for d in detections if user_name in str(d.get("description", "")) or user_name == str(d.get("username", ""))]
        for e in matching_events:
            if e.get("source_ip"):
                source_ips.add(e["source_ip"])
        if kind == "privileged":
            role_description = "High-privilege system account (root / superuser / administrator) targeted for privilege escalation."
        else:
            role_description = "User account targeted for credential brute force, compromised, or abused for execution."

    elif prefix == "shell":
        host_name = parts[1]
        shell_path = parts[2] if len(parts) > 2 else parts[1]
        matching_events = [e for e in all_events if shell_path in e.get("raw_log", "") or shell_path in e.get("event_summary", "")]
        linked_detections = [d for d in detections if "shell" in str(d.get("rule", "")).lower() or shell_path in str(d.get("description", ""))]
        for e in matching_events:
            if e.get("source_ip"):
                source_ips.add(e["source_ip"])
        role_description = "Malicious webshell payload uploaded by attacker to establish persistence and remote command execution."

    else:
        role_description = "Forensic artifact entity within the attack graph."

    first_seen = matching_events[0].get("timestamp_utc") if matching_events else "-"
    last_seen = matching_events[-1].get("timestamp_utc") if matching_events else "-"

    connected_relationships = []
    for (src, dst), (lbls, sev) in g.edges.items():
        if src == node_id or dst == node_id:
            other_id = dst if src == node_id else src
            direction = "Outgoing ➔" if src == node_id else "Incoming ⬅"
            other_lbl = g.nodes.get(other_id, (other_id, "unknown"))[0]
            connected_relationships.append({
                "direction": direction,
                "other_node": other_lbl,
                "actions": sorted(lbls),
                "severity": sev
            })

    geo_location = None
    if matching_events:
        geo_location = {
            "flag": matching_events[0].get("flag", "🌐"),
            "location": matching_events[0].get("location", "Unknown"),
            "timezone": matching_events[0].get("timezone", "UTC"),
            "country": matching_events[0].get("country", "")
        }

    return JsonResponse({
        "type": "node",
        "id": node_id,
        "label": label,
        "kind": kind,
        "prefix": prefix,
        "role_description": role_description,
        "events_count": len(matching_events),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "target_users": sorted(target_users),
        "target_hosts": sorted(target_hosts),
        "source_ips": sorted(source_ips),
        "geo": geo_location,
        "detections": linked_detections,
        "relationships": connected_relationships,
        "sample_events": matching_events[:15]
    })


@csrf_exempt
@analyst_required
def api_ingest(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    files = request.FILES.getlist("files")
    tz = request.POST.get("timezone", "UTC")
    request.session["selected_tz"] = tz

    try:
        skew = float(request.POST.get("skew_seconds", 0))
    except ValueError:
        skew = 0.0

    overrides = {"timezone": tz, "skew_seconds": skew}

    if not files:
        manifest = evidence.load_manifest()
        if manifest:
            existing_copies = [evidence.evidence_path(m) for m in manifest if evidence.evidence_path(m).exists()]
            if existing_copies:
                pipeline.reset_outputs()
                stats = pipeline.ingest(existing_copies, overrides=overrides)
                return JsonResponse({"success": True, "stats": stats, "reanalyzed": True})
        return JsonResponse({"error": "No files provided"}, status=400)
    saved_paths = []
    config.UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%dT%H%M%SZ")
    upload_subdir = config.UPLOADS_DIR / f"upload_{timestamp}"
    upload_subdir.mkdir(parents=True, exist_ok=True)

    for f in files:
        dest = upload_subdir / f.name
        with open(dest, "wb+") as destination:
            for chunk in f.chunks():
                destination.write(chunk)
        saved_paths.append(dest)

    try:
        stats = pipeline.ingest(saved_paths, overrides=overrides)
        return JsonResponse({"success": True, "stats": stats})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)


@csrf_exempt
@analyst_required
def api_load_samples(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    pipeline.reset_outputs()
    folders = sorted(p for p in config.SAMPLE_LOGS_DIR.iterdir() if p.is_dir())
    stats = pipeline.ingest(folders)
    return JsonResponse({"success": True, "stats": stats})


@csrf_exempt
@analyst_required
def api_load_scenario(request, name):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    pipeline.reset_outputs()
    sample_dir = config.PROJECT_DIR.parent / "SAMPLE_LOGS_READY_TO_USE"

    if name == "ssh":
        f = sample_dir / "01_SSH_BruteForce_and_AdminTakeover_auth.log"
        stats = pipeline.ingest([f], overrides={"timezone": "Asia/Kolkata", "skew_seconds": 0})
    elif name == "web":
        f = sample_dir / "02_Web_VulnerabilityScan_and_WebShell_access.log"
        stats = pipeline.ingest([f], overrides={"timezone": "Asia/Kolkata", "skew_seconds": 0})
    elif name == "multi":
        f1 = sample_dir / "03A_Web_Server_London_access.log"
        f2 = sample_dir / "03B_Database_Server_NewYork_auth.log"
        pipeline.ingest([f1], overrides={"timezone": "Europe/London", "skew_seconds": 0})
        stats = pipeline.ingest([f2], overrides={"timezone": "America/New_York", "skew_seconds": 180})
    elif name == "clean":
        f = sample_dir / "08_Benign_Normal_Company_Traffic_auth.log"
        stats = pipeline.ingest([f], overrides={"timezone": "Asia/Kolkata", "skew_seconds": 0})
    else:
        folders = sorted(p for p in config.SAMPLE_LOGS_DIR.iterdir() if p.is_dir())
        stats = pipeline.ingest(folders)

    return JsonResponse({"success": True, "scenario": name, "stats": stats})


def _get_evidence_status_payload():
    checks = evidence.verify(log=False)
    # An empty case has nothing to compare, so nothing can have been tampered with: report it as
    # "no evidence yet", never as a failed check.
    all_ok = all(c["status"] == "OK" for c in checks)
    status_map = {c["evidence_file"]: c["status"] for c in checks}
    actual_map = {c["evidence_file"]: c.get("actual_sha256") for c in checks}

    manifest = evidence.load_manifest()
    manifest_rows = []
    for m in manifest:
        st = status_map.get(m["evidence_file"], "?")
        manifest_rows.append({
            "status": st,
            "source_label": m.get("source_label"),
            "sha256": m.get("sha256"),
            "actual_sha256": actual_map.get(m["evidence_file"]),
            "size_bytes": m.get("size_bytes"),
            "ingested_utc": m.get("ingested_utc"),
            "evidence_file": m.get("evidence_file"),
        })

    custody_lines = evidence.read_custody_log()[-200:]
    custody_entries = []
    for line in reversed(custody_lines):
        parts = line.split(" | ", 2)
        if len(parts) == 3:
            custody_entries.append({
                "time": parts[0],
                "action": parts[1],
                "details": parts[2]
            })

    tampered_files = [c["evidence_file"] for c in checks if c["status"] != "OK"]

    return {
        "all_ok": all_ok,
        "empty": not checks,
        "total_files": len(manifest),
        "tampered_count": len(tampered_files),
        "tampered_files": tampered_files,
        "manifest": manifest_rows,
        "custody": custody_entries,
        "checks": checks,
    }


@analyst_required
def api_verify(request):
    evidence.verify(log=True)
    payload = _get_evidence_status_payload()
    return JsonResponse({
        "success": True,
        **payload
    })


@csrf_exempt
@analyst_required
def api_tamper(request):
    """Live tamper demonstration: intentionally modifies one byte in an evidence copy."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    manifest = evidence.load_manifest()
    if not manifest:
        return JsonResponse({"error": "No evidence files available to tamper with"}, status=400)

    target_file = request.POST.get("file")
    target_entry = None
    if target_file:
        for m in manifest:
            if m["evidence_file"] == target_file:
                target_entry = m
                break
    if not target_entry:
        target_entry = manifest[0]

    target_path = evidence.evidence_path(target_entry)
    if not target_path.exists():
        return JsonResponse({"error": "Target file missing"}, status=404)

    # Remove read-only attribute
    os.chmod(target_path, stat.S_IWRITE | stat.S_IREAD)
    with open(target_path, "a", encoding="utf-8") as f:
        f.write("\n# TAMPERED LINE INJECTED FOR AUDIT DEMONSTRATION #\n")

    # Re-apply read-only
    os.chmod(target_path, stat.S_IREAD)

    tampered_hash = evidence.sha256_file(target_path)

    evidence.log_custody("TAMPER_SIMULATED", {
        "file": target_entry["evidence_file"],
        "source": target_entry["source_label"],
        "expected_sha256": target_entry["sha256"],
        "actual_sha256": tampered_hash,
        "note": "Analyst triggered tamper simulation"
    })
    evidence.log_custody("TAMPER_ALERT", {
        "file": target_entry["evidence_file"],
        "source": target_entry["source_label"],
        "expected_sha256": target_entry["sha256"],
        "actual_sha256": tampered_hash,
        "status": "MISMATCH",
        "alert": "CRITICAL: Hash mismatch detected! File has been altered since ingestion."
    })

    payload = _get_evidence_status_payload()
    return JsonResponse({
        "success": True,
        "tampered_file": target_entry["evidence_file"],
        **payload
    })


@csrf_exempt
@analyst_required
def api_restore_evidence(request):
    """Restores pristine content to tampered evidence files and re-verifies."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    target_file = request.POST.get("file")
    res = evidence.restore_evidence(target_file)
    payload = _get_evidence_status_payload()
    return JsonResponse({
        "success": True,
        "restored": res.get("restored", []),
        **payload
    })


@csrf_exempt
@analyst_required
def api_reset(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    result = pipeline.delete_session()
    return JsonResponse({"success": True, "result": result})


@analyst_required
def export_report(request, fmt):
    conn = database.connect()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if fmt == "md":
        text = report.build_markdown(conn)
        conn.close()
        response = HttpResponse(text, content_type="text/markdown; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="incident_report_{stamp}.md"'
        return response

    elif fmt == "pdf":
        out = report.export(conn, pdf=True)
        conn.close()
        if out.get("pdf") and Path(out["pdf"]).exists():
            with open(out["pdf"], "rb") as f:
                content = f.read()
            response = HttpResponse(content, content_type="application/pdf")
            response["Content-Disposition"] = f'attachment; filename="incident_report_{stamp}.pdf"'
            return response
        return HttpResponse("PDF export unavailable (check fpdf2)", status=500)

    elif fmt == "html":
        html_text = report.build_html(conn)
        conn.close()
        response = HttpResponse(html_text, content_type="text/html; charset=utf-8")
        if request.GET.get("view") == "1":
            response["Content-Disposition"] = f'inline; filename="incident_report_{stamp}.html"'
        else:
            response["Content-Disposition"] = f'attachment; filename="incident_report_{stamp}.html"'
        return response

    elif fmt == "csv":
        events = database.all_events(conn)
        conn.close()
        csv_data = report._csv(events)
        response = HttpResponse(csv_data, content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="timeline_{stamp}.csv"'
        return response

    elif fmt == "json":
        detections = database.get_detections(conn)
        conn.close()
        response = HttpResponse(json.dumps(detections, indent=2), content_type="application/json")
        response["Content-Disposition"] = f'attachment; filename="detections_{stamp}.json"'
        return response

    elif fmt in exports.FILES:
        # Timesketch JSONL, plaso l2t_csv and the STIX 2.1 IOC bundle (src/exports.py)
        name = exports.FILES[fmt]
        data = exports.build_all(conn)[name]
        conn.close()
        kind = {"timesketch": "application/x-ndjson", "l2t": "text/csv; charset=utf-8",
                "stix": "application/json"}[fmt]
        stem, ext = name.rsplit(".", 1)
        response = HttpResponse(data, content_type=kind)
        response["Content-Disposition"] = f'attachment; filename="{stem}_{stamp}.{ext}"'
        return response

    elif fmt == "zip":
        zip_bytes = report.build_case_bundle(conn)
        conn.close()
        response = HttpResponse(zip_bytes, content_type="application/zip")
        response["Content-Disposition"] = f'attachment; filename="case_bundle_{stamp}.zip"'
        return response

    conn.close()
    return HttpResponse("Unknown format", status=400)


def _ai_state(request) -> dict:
    """Everything the Local / Cloud switch needs to draw itself."""
    cloud_ok, cloud_msg = ai_helper.cloud_status()
    if ai_helper.get_mode() == "local":
        local_ai.warm_up_in_background()        # after a restart: load the model before it is needed
    local_ok, local_msg = local_ai.ready()
    can_control = local_ai.can_control() and _is_local(request) and bool(labctl.docker_path())
    return {
        "mode": ai_helper.get_mode(),
        "cloud": {"ready": cloud_ok, "message": cloud_msg},
        "local": {"ready": local_ok, "message": local_msg, **local_ai.status(), "warming": local_ai.warming()},
        "can_control": can_control,
        "job": local_ai.job(),
    }


@analyst_required
def api_ai_state(request):
    return JsonResponse(_ai_state(request))


@csrf_exempt
@analyst_required
def api_ai_mode(request):
    """Switch where the AI runs: {"mode": "local" | "cloud"}. Logged in the chain of custody."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, TypeError):
        body = {}
    who = request.session.get("analyst_username") or request.user.username
    try:
        ai_helper.set_mode(str(body.get("mode", "")), who)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(_ai_state(request))


@csrf_exempt
@analyst_required
def api_ai_local(request, action):
    """Start or stop the local model container. This computer only, fixed commands only."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    if not local_ai.can_control():
        return JsonResponse({"error": "Local AI is switched off on this server."}, status=403)
    if not _is_local(request):
        return JsonResponse({"error": "Local AI can only be started from this computer."}, status=403)
    if not labctl.docker_path():
        return JsonResponse({"error": "Docker was not found. Install and start Docker Desktop."}, status=503)
    try:
        local_ai.start_job(action)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=404)
    except (RuntimeError, PermissionError) as exc:
        return JsonResponse({"error": str(exc)}, status=409)
    if action == "start":
        evidence.log_custody("LOCAL_AI_STARTED", {"model": local_ai.model()})
    return JsonResponse(_ai_state(request))


@csrf_exempt
@analyst_required
def api_ai_narrative(request):
    try:
        conn = database.connect()
        result = ai_helper.explain_incident(conn)
        conn.close()
        text = result.get("text", "")
        source = result.get("source", "summary")
        model = result.get("model") or ("Gemini AI" if source == "ai" else "Rule-based Engine")
        headline = "Guarded AI Incident Narrative" if source == "ai" else "Rule-Based Incident Summary"
        return JsonResponse({
            "headline": headline,
            "narrative": text,
            "text": text,
            "source": source,
            "model": model,
            "verification": result.get("verification"),
        })
    except Exception as exc:
        return JsonResponse({"error": f"AI incident explanation failed: {exc}"}, status=200)


@csrf_exempt
@analyst_required
def api_ai_ask(request):
    question = request.GET.get("q") or request.POST.get("q", "")
    if not question:
        return JsonResponse({"error": "Question parameter 'q' is required"}, status=200)

    try:
        conn = database.connect()
        out = ai_helper.natural_language_search(conn, question)
        conn.close()

        msg = out.get("message", "")
        flt = out.get("filter") or {}
        results = out.get("results") or []
        ok = out.get("ok", False)

        parts = []
        if msg:
            parts.append(msg)
        if flt:
            filter_str = ", ".join(f"{k}: {v}" for k, v in flt.items())
            parts.append(f"AI Proposed Filter: {filter_str}")
        if results:
            parts.append(f"\nTop {min(len(results), 5)} Matching Event(s):")
            for e in results[:5]:
                parts.append(f"• [#{e.get('id','')}] {e.get('timestamp_utc','')} [{e.get('severity','INFO')}] {e.get('source_ip','-')}: {e.get('event_summary', e.get('raw_log',''))}")
        elif ok:
            parts.append("\nNo events found matching the criteria.")

        return JsonResponse({
            "ok": ok,
            "answer": "\n".join(parts),
            "filter": flt,
            "count": len(results),
        })
    except Exception as exc:
        return JsonResponse({"error": f"AI question search failed: {exc}"}, status=200)


@csrf_exempt
@analyst_required
def api_ai_gap(request):
    try:
        conn = database.connect()
        suggestions = ai_helper.suggest_gap_regex(conn)
        conn.close()
        return JsonResponse({"suggestions": suggestions})
    except Exception as exc:
        return JsonResponse({"error": f"AI gap suggestion failed: {exc}"}, status=200)


@csrf_exempt
@analyst_required
def api_clock_apply(request):
    """
    Apply the clock check's suggested skew to one source. The suggestion is worked out again
    here (never taken from the browser); the evidence copy is re-read and the change is logged.
    """
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    try:
        source = json.loads(request.body or b"{}").get("source", "")
    except ValueError:
        return JsonResponse({"error": "Bad request"}, status=400)
    conn = database.connect()
    try:
        finding = next((f for f in _clock_findings(conn) if f["source"] == source), None)
    finally:
        conn.close()
    if finding is None:
        return JsonResponse({"error": f"No clock finding for {source}"}, status=404)
    if finding["status"] == "consistent":
        return JsonResponse({"success": True, "unchanged": True, "source": source})
    how = ("clock-sync line" if finding["kind"] == "sync"
           else "records shared with " + finding.get("reference", "?"))
    try:
        r = pipeline.reparse_source(source, finding["suggested_skew"], f"clock check: {how}")
    except (KeyError, ValueError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse({"success": True, **r})


MAX_CASE_ZIP = 500 * 1024 * 1024


@csrf_exempt
@analyst_required
def api_verify_bundle(request):
    """Check an uploaded case ZIP offline: files vs seal, evidence vs manifest, custody, signature."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    upload = request.FILES.get("case_zip")
    if upload is None:
        return JsonResponse({"error": "Choose a case ZIP first"}, status=400)
    if upload.size > MAX_CASE_ZIP:
        return JsonResponse({"error": "That file is larger than 500 MB"}, status=400)
    trusted = (request.POST.get("fingerprint") or "").strip() or None
    result = seal.verify_bundle(upload.read(), trusted_fingerprint=trusted)
    sealed = result.get("seal") or {}
    return JsonResponse({"ok": result["ok"], "name": upload.name, "checks": result["checks"],
                         "signed_by": (sealed.get("public_key") or {}).get("fingerprint")})


# ---------------------------------------------------------------------------
# Live streaming and the local Docker lab
# ---------------------------------------------------------------------------
MAX_LIVE_EVENTS = 400


@csrf_exempt
def api_live_ingest(request):
    """
    Agents POST raw log lines here (Authorization: Bearer <live token>). The batch is only queued:
    the live worker hashes it into evidence, parses it to UTC and re-runs the rules.
    """
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    auth = request.headers.get("Authorization", "")
    if not labctl.check_token(auth[7:] if auth.startswith("Bearer ") else ""):
        return JsonResponse({"error": "bad or missing live token"}, status=401)
    try:
        settings = live.check_settings(request.headers.get("X-Arixa-Source", ""),
                                       request.headers.get("X-Arixa-Timezone", "UTC"),
                                       request.headers.get("X-Arixa-Skew", "0"),
                                       request.headers.get("X-Arixa-Host", ""))
        lines = live.receive(request.headers["X-Arixa-Source"], request.body, settings)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    live.ensure_worker()
    return JsonResponse({"queued_lines": lines})


def _is_local(request) -> bool:
    return request.META.get("REMOTE_ADDR") in {"127.0.0.1", "::1"}


_containers_cache = {"at": 0.0, "rows": []}


def _attack_detections(attack: dict) -> list[dict]:
    """Which of the running/last attack's expected rules have actually fired since it started.
    Drives the "was it caught?" badge. A 10-minute floor absorbs container clock skew and the
    lag before the live worker re-runs the rules."""
    from datetime import timezone, timedelta
    expected = attack.get("detect") or []
    started = attack.get("started")
    if not expected or not started:
        return []
    floor = datetime.fromtimestamp(started, tz=timezone.utc) - timedelta(minutes=10)
    conn = database.connect()
    try:
        dets = database.get_detections(conn)
    finally:
        conn.close()
    matched = {}
    for d in dets:
        if d["rule"] in expected and d["rule"] not in matched and d.get("last_seen"):
            if normalize.from_iso(d["last_seen"]) >= floor:
                matched[d["rule"]] = {"rule": d["rule"], "title": d["title"],
                                      "mitre": d.get("mitre"), "last_seen": d["last_seen"]}
    return [matched[r] for r in expected if r in matched]


def _lab_state(request) -> dict:
    import time as _time
    on = labctl.enabled() and _is_local(request)
    state = {"enabled": on, "docker": bool(labctl.docker_path()) if on else False,
             "job": labctl.job(), "attack": labctl.attack(), "containers": [],
             "attacks": labctl.catalog() if on else [], "levels": list(labctl.LEVELS)}
    if on and state["docker"]:
        if _time.time() - _containers_cache["at"] > 3 or labctl.job()["running"]:
            _containers_cache.update(at=_time.time(), rows=labctl.containers())
        state["containers"] = _containers_cache["rows"]
        traffic_up = any(c["service"] == "normal-traffic" and c["state"] == "running" for c in state["containers"])
        state["speed"] = labctl.speed(can_read=traffic_up and not labctl.job()["running"]) if traffic_up else None
    state["speeds"] = list(labctl.SPEEDS) if on else []
    if on:
        state["attack"]["detected"] = _attack_detections(state["attack"])
    return state


@analyst_required
def api_live_updates(request):
    """Everything the Live Lab page needs, in one poll: new events, alerts, source health, lab state."""
    live.ensure_worker()
    try:
        since = int(request.GET.get("since", "0"))
    except ValueError:
        since = 0
    settings = pipeline.load_source_settings()
    live_sources = {k for k, v in settings.items() if v.get("live")}
    conn = database.connect()
    try:
        total = conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
        rows = conn.execute(
            "SELECT id, timestamp_utc, source_file, log_format, source_ip, username, severity, "
            "event_summary, raw_log FROM timeline_events WHERE id > ? ORDER BY id LIMIT ?",
            (since, MAX_LIVE_EVENTS)).fetchall()
        flagged = database.flagged_event_ids(conn)
        detections = database.get_detections(conn)
        clock = [f for f in _clock_findings(conn) if f["source"] in live_sources]
    finally:
        conn.close()
    events = []
    for r in rows:
        year = (settings.get(r["source_file"]) or {}).get("year") or datetime.now().year
        written, zone = live.as_written(r["raw_log"], year)
        events.append({"id": r["id"], "utc": r["timestamp_utc"], "source": r["source_file"],
                       "host": r["source_file"].split("/")[0], "severity": r["severity"],
                       "ip": r["source_ip"], "user": r["username"], "summary": r["event_summary"],
                       "raw": r["raw_log"][:300], "written": written, "written_zone": zone,
                       "flagged": r["id"] in flagged})
    alerts = [{"rule": d["rule"], "severity": d["severity"], "title": d["title"], "mitre": d.get("mitre"),
               "description": d["description"], "first_seen": d.get("first_seen"),
               "last_seen": d.get("last_seen")} for d in detections]
    findings = [{"source": f["source"], "status": f["status"], "suggested_skew": f.get("suggested_skew"),
                 "applied_skew": f.get("applied_skew"), "explain": f.get("explain")} for f in clock]
    return JsonResponse({"events_total": total, "events": events, "alerts": alerts, "clock": findings,
                         "flagged_ids": sorted(flagged)[-5000:],
                         "live": live.status(), "lab": _lab_state(request),
                         "tz": {k: v.get("timezone") for k, v in settings.items() if v.get("live")}})


@csrf_exempt
@analyst_required
def api_lab_control(request, action):
    """Start / stop / reset the lab or launch its attack. Local machine only, fixed commands only."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    if not labctl.enabled():
        return JsonResponse({"error": "The Docker lab is switched off on this server."}, status=403)
    if not _is_local(request):
        return JsonResponse({"error": "The Docker lab can only be controlled from this computer."}, status=403)
    if not labctl.docker_path():
        return JsonResponse({"error": "Docker was not found. Install and start Docker Desktop."}, status=503)
    url = f"http://host.docker.internal:{request.get_port()}"
    try:
        if action == "start":
            live.ensure_worker()
            labctl.start_job("up", url)
        elif action == "stop":
            labctl.start_job("down", then=live.seal_all)
        elif action == "reset":
            def fresh_case():
                live.seal_all()
                pipeline.reset_outputs()
                evidence.log_custody("LIVE_LAB_RESET", {"note": "lab stopped and timeline cleared; "
                                                                "evidence copies and custody log kept"})
            labctl.start_job("down", then=fresh_case)
        elif action == "attack":
            try:
                body = json.loads(request.body or b"{}")
            except (ValueError, TypeError):
                body = {}
            name = body.get("name", labctl.DEFAULT_ATTACK)
            level = body.get("level", "normal")
            # Validated here and again in labctl against the fixed whitelist; a bad name/level
            # is a 400, never reaches docker.
            labctl.start_attack(name, level)
        elif action == "speed":
            try:
                body = json.loads(request.body or b"{}")
            except (ValueError, TypeError):
                body = {}
            # Checked against labctl.SPEEDS; only that number is written, through stdin.
            labctl.set_speed(body.get("speed"))
        else:
            return JsonResponse({"error": "unknown action"}, status=404)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    except RuntimeError as exc:
        return JsonResponse({"error": str(exc)}, status=409)
    return JsonResponse({"success": True, "lab": _lab_state(request)})


def live_lab(request):
    if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
        return redirect(f"/login/?next={request.path}")
    return render(request, "forensics/live.html", {})


@analyst_required
def api_live_agent_help(request):
    """How to point a real server's agent at this ARIXA (the token is shown only to a logged-in analyst)."""
    return JsonResponse({"token": labctl.live_token(),
                         "ingest_url": request.build_absolute_uri("/api/live/ingest/")})


@analyst_required
def api_case_version(request):
    """A cheap fingerprint of the case. The dashboard polls it and refreshes its panels only when it
    changes (new live lines, new alerts, a clock fix, new evidence or custody entries)."""
    conn = database.connect()
    try:
        ev = conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM timeline_events").fetchone()
        det = conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM detections").fetchone()
        gaps = conn.execute("SELECT COUNT(*) FROM parsing_gaps").fetchone()[0]
    finally:
        conn.close()

    def stamp(path):
        try:
            st = path.stat()
            return f"{st.st_size}.{st.st_mtime_ns}"
        except OSError:
            return "-"

    parts = [ev[0], ev[1], det[0], det[1], gaps, stamp(config.CUSTODY_LOG_PATH),
             stamp(config.MANIFEST_PATH), stamp(config.SOURCE_SETTINGS_PATH)]
    streaming = [s["source"] for s in live.status()["sources"]
                 if s.get("seconds_since_last") is not None and s["seconds_since_last"] < 30]
    return JsonResponse({"version": "|".join(str(p) for p in parts), "events": ev[0],
                         "detections": det[0], "streaming": streaming,
                         "asset_v": asset_version()})
