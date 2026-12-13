"""
Optional Firebase sign-in for the ARIXA console.

The browser signs in with Firebase (Google or email + password) and sends us the Firebase
ID token. We check that token ourselves against Google's public keys (signature, expiry,
audience = our project, issuer), so no Firebase service-account secret is needed on the
server. Then only allow-listed, verified email addresses get an analyst session.

Settings (environment variables, or KEY=value lines in src/.env - which git ignores):
    FIREBASE_API_KEY, FIREBASE_AUTH_DOMAIN, FIREBASE_PROJECT_ID, FIREBASE_APP_ID
        The web-app config from the Firebase console. These are public by design (they
        identify the project; they do not grant access), but keep them out of git anyway.
    FIREBASE_ALLOWED_EMAILS
        Who may sign in: comma-separated emails and/or whole domains ("@example.com"),
        or "*" = anyone who registers (any verified Firebase account).
        Empty = nobody (fails closed).
    ARIXA_DEMO_LOGIN
        "on" (default) keeps the admin/admin demo form and buttons; "off" removes them so
        Firebase is the only way in (use this for a public deployment).
"""
import os

import config

WEB_KEYS = {"apiKey": "FIREBASE_API_KEY", "authDomain": "FIREBASE_AUTH_DOMAIN",
            "projectId": "FIREBASE_PROJECT_ID", "appId": "FIREBASE_APP_ID"}
SDK_VERSION = "13.5.0"          # Firebase JS SDK loaded from www.gstatic.com on the login page


def _env_file() -> dict:
    values = {}
    path = config.PROJECT_DIR / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def setting(name: str, default: str = "") -> str:
    return (os.environ.get(name) or _env_file().get(name) or default).strip()


def web_config() -> dict | None:
    """The config the login page needs, or None when Firebase is not set up (all four keys)."""
    cfg = {js: setting(env) for js, env in WEB_KEYS.items()}
    return cfg if all(cfg.values()) else None


def enabled() -> bool:
    return web_config() is not None


def open_registration() -> bool:
    return "*" in [r.strip() for r in setting("FIREBASE_ALLOWED_EMAILS").split(",")]


def demo_login_enabled() -> bool:
    return setting("ARIXA_DEMO_LOGIN", "on").lower() not in {"off", "0", "false", "no"}


def allowed(email: str) -> bool:
    email = (email or "").strip().lower()
    if "@" not in email:
        return False
    rules = [r.strip().lower() for r in setting("FIREBASE_ALLOWED_EMAILS").split(",") if r.strip()]
    if "*" in rules:
        return True                     # open registration: any verified account may sign in
    domain = "@" + email.rsplit("@", 1)[1]
    return any(rule == email or (rule.startswith("@") and rule == domain) for rule in rules)


class FirebaseLoginError(Exception):
    """Shown to the user as-is, so keep messages short and free of token contents."""


def _verify_token(id_token: str, project_id: str) -> dict:
    # Split out so tests can replace it without reaching Google.
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token as google_id_token
    return google_id_token.verify_firebase_token(id_token, google_requests.Request(), audience=project_id)


def check(id_token: str) -> dict:
    """Verify a Firebase ID token and apply our rules. Returns the identity for the session."""
    cfg = web_config()
    if not cfg:
        raise FirebaseLoginError("Firebase sign-in is not set up on this server.")
    if not id_token or len(id_token) > 8192:
        raise FirebaseLoginError("Missing sign-in token.")
    try:
        claims = _verify_token(id_token, cfg["projectId"])
    except Exception:
        raise FirebaseLoginError("The Firebase sign-in token could not be verified. Please sign in again.")
    if not claims:
        raise FirebaseLoginError("The Firebase sign-in token could not be verified. Please sign in again.")
    # verify_firebase_token checks signature, expiry and audience; check the issuer too.
    if claims.get("iss") != f"https://securetoken.google.com/{cfg['projectId']}" or not claims.get("sub"):
        raise FirebaseLoginError("This token was issued for a different Firebase project.")

    email = (claims.get("email") or "").strip().lower()
    if not email:
        raise FirebaseLoginError("Your Firebase account has no email address.")
    if not claims.get("email_verified"):
        # Without this, anyone could sign up with someone else's (allow-listed) address.
        raise FirebaseLoginError("Please verify your email address first (check your inbox), then sign in again.")
    if not allowed(email):
        raise FirebaseLoginError(f"{email} is not allowed to use this ARIXA console.")
    return {
        "uid": claims["sub"],
        "email": email,
        "name": claims.get("name") or email.split("@")[0],
        "provider": (claims.get("firebase") or {}).get("sign_in_provider", "unknown"),
    }
