"""Template context shared by every page."""
from pathlib import Path

from django.conf import settings

# The project's own scripts and styles. Their newest change time goes into each <script>/<link> URL
# (?v=...), so a browser can never keep running an old copy from its cache after they change.
_OWN_ASSETS = ("js/app.js", "js/live.js", "css/styles.css", "css/live.css", "css/start.css", "js/start.js")


def asset_version() -> str:
    newest = 0
    for base in getattr(settings, "STATICFILES_DIRS", []):
        for name in _OWN_ASSETS:
            try:
                newest = max(newest, int((Path(base) / name).stat().st_mtime))
            except OSError:
                pass
    return str(newest)


def assets(request):
    return {"asset_v": asset_version()}
