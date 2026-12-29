"""GhostTrace — digital footprint intelligence for public sources.

The package exposes :func:`create_app`, a Flask application factory. The app
uses a small settings object (:class:`ghosttrace.config.Settings`) and keeps
its extension state in ``app.extensions["ghosttrace"]`` so tests can inject a
fake collector runner.
"""
from __future__ import annotations

__version__ = "1.0.0"

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from flask import Flask, jsonify, render_template, request

from .config import APP_NAME, Settings

__all__ = ["__version__", "create_app"]


# --------------------------------------------------------------------------- jinja helpers
def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _format_dt(value: Any, fmt: str = "%Y-%m-%d %H:%M UTC") -> str:
    dt = _parse_dt(value)
    if dt is None:
        return "—"
    return dt.astimezone(timezone.utc).strftime(fmt)


def _time_ago(value: Any) -> str:
    dt = _parse_dt(value)
    if dt is None:
        return "—"
    seconds = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    if seconds < 86400 * 30:
        return f"{seconds // 86400}d ago"
    return dt.strftime("%Y-%m-%d")


def _format_duration(ms: Any) -> str:
    try:
        value = float(ms)
    except (TypeError, ValueError):
        return "—"
    if value < 1000:
        return f"{int(value)} ms"
    seconds = value / 1000
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, sec = divmod(int(seconds), 60)
    return f"{minutes}m {sec}s"


def _status_label(status: Any) -> str:
    from .models import STATUS_LABELS

    return STATUS_LABELS.get(status, str(status or "").replace("_", " ").title())


def _target_type_label(inv_type: Any) -> str:
    return {"username": "Username", "email": "Email address", "domain": "Domain"}.get(inv_type, str(inv_type))


def _to_json(value: Any) -> str:
    """Pretty JSON for template display / data attributes (HTML-safe by Jinja)."""
    import json

    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


def _short(text: Any, limit: int = 48) -> str:
    text = str(text if text is not None else "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


STATUS_TONE = {
    "confirmed": "success",
    "unavailable": "slate",
    "inconclusive": "amber",
    "error": "red",
    "not_configured": "violet",
    "informational": "cyan",
    "completed": "success",
    "running": "cyan",
    "queued": "slate",
    "failed": "red",
    "high": "red",
    "medium": "amber",
    "low": "cyan",
    "info": "slate",
}


# --------------------------------------------------------------------------- factory
def create_app(
    settings: Settings | None = None,
    *,
    start_runner: Callable[[Flask, str], None] | None = None,
    initialize_database: bool = True,
) -> Flask:
    """Create a configured GhostTrace Flask application.

    Parameters
    ----------
    settings:
        Optional :class:`Settings`; defaults to ``Settings.from_env()``.
    start_runner:
        Callable used to start the background collector run for a new
        investigation. Defaults to :func:`ghosttrace.investigation.start_investigation_async`.
        Tests inject a synchronous or no-op runner.
    initialize_database:
        When true (default) the SQLite schema is created and investigations left
        queued/running by a previous process are marked interrupted.
    """
    settings = settings or Settings.from_env()

    app = Flask(
        __name__,
        template_folder=str(settings.template_dir),
        static_folder=str(settings.static_dir),
        static_url_path="/static",
    )
    app.config.update(
        SECRET_KEY=settings.secret_key,
        JSON_SORT_KEYS=False,
        MAX_CONTENT_LENGTH=64 * 1024,  # JSON bodies are tiny; reject oversized uploads
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        TEMPLATES_AUTO_RELOAD=settings.debug,
    )

    logging.basicConfig(level=logging.DEBUG if settings.debug else logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app.logger.setLevel(logging.DEBUG if settings.debug else logging.INFO)

    from . import db
    from .investigation import start_investigation_async

    if initialize_database:
        db.init_db(settings.db_path)
        try:
            interrupted = db.mark_interrupted_investigations(settings.db_path)
            if interrupted:
                app.logger.warning("Marked %d interrupted investigation(s) as failed after restart", interrupted)
        except db.DatabaseError as exc:
            app.logger.error("Could not reconcile interrupted investigations: %s", type(exc).__name__)
    else:
        Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
        Path(settings.graph_dir).mkdir(parents=True, exist_ok=True)

    app.extensions["ghosttrace"] = {
        "settings": settings,
        "start_runner": start_runner or start_investigation_async,
    }

    from .api.routes import api_bp
    from .views import views_bp

    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp)

    # ------------------------------------------------------------------ jinja
    app.jinja_env.filters["dt"] = _format_dt
    app.jinja_env.filters["timeago"] = _time_ago
    app.jinja_env.filters["duration"] = _format_duration
    app.jinja_env.filters["status_label"] = _status_label
    app.jinja_env.filters["type_label"] = _target_type_label
    app.jinja_env.filters["tojson_pretty"] = _to_json
    app.jinja_env.filters["short"] = _short
    app.jinja_env.globals["APP_NAME"] = APP_NAME
    app.jinja_env.globals["APP_VERSION"] = __version__
    app.jinja_env.globals["status_tone"] = lambda s: STATUS_TONE.get(s, "slate")

    @app.context_processor
    def _inject_globals() -> dict[str, Any]:
        return {
            "current_path": request.path,
            "config_integrations": settings.integration_status(),
        }

    # ------------------------------------------------------------------ errors
    @app.errorhandler(404)
    def _not_found(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found."}), 404
        return render_template("error.html", code=404, title="Page not found", message="The page or investigation you requested does not exist."), 404

    @app.errorhandler(405)
    def _method_not_allowed(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Method not allowed."}), 405
        return render_template("error.html", code=405, title="Method not allowed", message="That action is not supported on this URL."), 405

    @app.errorhandler(413)
    def _too_large(_error):
        return jsonify({"error": "Request body is too large."}), 413

    @app.errorhandler(500)
    def _server_error(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "An unexpected server error occurred."}), 500
        return render_template("error.html", code=500, title="Unexpected error", message="Something went wrong while rendering this page. Check the application log for details."), 500

    return app
