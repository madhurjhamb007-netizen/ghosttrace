"""REST API blueprint for GhostTrace."""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from flask import Blueprint, Response, current_app, jsonify, request, url_for

from .. import db, graph
from ..config import VERSION
from ..investigation import create_investigation
from ..models import InvestigationStatus, TargetType
from ..report import build_bundle, build_json_report, render_pdf_report
from ..validation import ValidationError, validate_target

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _settings():
    return current_app.extensions["ghosttrace"]["settings"]


def _store():
    return current_app.extensions["ghosttrace"]


def _error(message: str, http_status: int, **extra):
    payload = {"error": message}
    payload.update(extra)
    return jsonify(payload), http_status


@api_bp.before_request
def _same_origin_guard():
    """Reject cross-site state-changing requests (CSRF hardening for a local tool)."""
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("Origin")
        if origin and origin != "null":
            host = urlsplit(origin).netloc.lower()
            if host != (request.host or "").lower():
                return _error("Cross-origin state-changing requests are not allowed.", 403)
        elif origin == "null":
            return _error("Cross-origin state-changing requests are not allowed.", 403)
    return None


@api_bp.errorhandler(db.DatabaseError)
def _handle_db_error(exc):  # pragma: no cover - exercised via API error path
    current_app.logger.error("Database error in API: %s", type(exc).__name__)
    return _error("A database error occurred. The request could not be completed.", 503)


# --------------------------------------------------------------------------- meta
@api_bp.get("/health")
def health():
    try:
        db.get_stats(_settings().db_path)
        database = "ok"
    except db.DatabaseError:
        return _error("Database is unavailable.", 503, status="degraded", database="error")
    return jsonify({"status": "ok", "database": database, "version": VERSION})


@api_bp.get("/config")
def config():
    settings = _settings()
    return jsonify({"version": VERSION, "integrations": settings.integration_status()})


@api_bp.get("/stats")
def stats():
    return jsonify(db.get_stats(_settings().db_path))


# --------------------------------------------------------------------------- validation
@api_bp.post("/validate")
def validate():
    payload = request.get_json(silent=True) or {}
    inv_type = str(payload.get("type") or "").strip().lower()
    value = payload.get("value") or ""
    if inv_type not in TargetType.values():
        return jsonify({"valid": False, "error": "Investigation type must be one of: username, email, domain.", "field": "type"})
    try:
        normalized = validate_target(inv_type, value)
    except ValidationError as exc:
        return jsonify({"valid": False, "error": exc.message, "field": exc.field})
    return jsonify({"valid": True, "normalized": normalized, "type": inv_type})


# --------------------------------------------------------------------------- investigations
@api_bp.post("/investigations")
def create():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _error("Request body must be a JSON object with 'type' and 'value'.", 400)
    inv_type = str(payload.get("type") or "").strip().lower()
    value = payload.get("value")
    if inv_type not in TargetType.values():
        return _error("Investigation type must be one of: username, email, domain.", 400, field="type")
    if value is None or (isinstance(value, str) and not value.strip()):
        return _error("A target value is required.", 400, field="value")
    settings = _settings()
    try:
        inv_id = create_investigation(settings, inv_type, value)
    except ValidationError as exc:
        return _error(exc.message, 400, field=exc.field)
    _store()["start_runner"](current_app._get_current_object(), inv_id)
    return (
        jsonify(
            {
                "id": inv_id,
                "status": InvestigationStatus.QUEUED,
                "url": url_for("views.investigation_page", inv_id=inv_id),
                "api_url": url_for("api.get_investigation", inv_id=inv_id),
            }
        ),
        202,
    )


@api_bp.get("/investigations")
def list_investigations():
    settings = _settings()
    try:
        limit = max(1, min(int(request.args.get("limit", 25)), 100))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        return _error("'limit' and 'offset' must be integers.", 400)
    inv_type = request.args.get("type") or None
    if inv_type and inv_type not in TargetType.values():
        return _error("Invalid 'type' filter.", 400)
    status = request.args.get("status") or None
    if status and status not in InvestigationStatus.values():
        return _error("Invalid 'status' filter.", 400)
    include_sample = request.args.get("include_sample", "1").lower() not in {"0", "false", "no"}
    q = (request.args.get("q") or "").strip()[:120] or None
    items, total = db.list_investigations(
        settings.db_path, limit=limit, offset=offset, q=q, inv_type=inv_type, status=status, include_sample=include_sample
    )
    return jsonify({"items": items, "total": total, "limit": limit, "offset": offset})


@api_bp.get("/investigations/<inv_id>")
def get_investigation(inv_id: str):
    bundle = build_bundle(_settings(), inv_id)
    if bundle is None:
        return _error("Investigation not found.", 404)
    return jsonify(bundle)


@api_bp.get("/investigations/<inv_id>/progress")
def get_progress(inv_id: str):
    settings = _settings()
    inv = db.get_investigation(settings.db_path, inv_id)
    if not inv:
        return _error("Investigation not found.", 404)
    findings = db.get_findings(settings.db_path, inv_id)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    return jsonify(
        {
            "id": inv_id,
            "status": inv["status"],
            "progress": inv["progress"],
            "error": inv["error"],
            "findings_count": len(findings),
            "latest_seq": max((f["seq"] for f in findings), default=0),
            "status_counts": counts,
            "assessment_ready": inv.get("assessment") is not None,
            "completed_at": inv.get("completed_at"),
        }
    )


@api_bp.delete("/investigations/<inv_id>")
def delete_investigation(inv_id: str):
    settings = _settings()
    inv = db.get_investigation(settings.db_path, inv_id)
    if not inv:
        return _error("Investigation not found.", 404)
    if inv["status"] in (InvestigationStatus.QUEUED, InvestigationStatus.RUNNING):
        return _error("This investigation is still running. Wait for it to finish before deleting.", 409)
    db.delete_investigation(settings.db_path, inv_id)
    graph.remove_graph_file(settings, inv_id)
    return jsonify({"deleted": True, "id": inv_id})


@api_bp.post("/investigations/<inv_id>/rerun")
def rerun_investigation(inv_id: str):
    settings = _settings()
    inv = db.get_investigation(settings.db_path, inv_id)
    if not inv:
        return _error("Investigation not found.", 404)
    if inv["status"] in (InvestigationStatus.QUEUED, InvestigationStatus.RUNNING):
        return _error("This investigation is still running. Wait for it to finish before re-running.", 409)
    try:
        new_id = create_investigation(settings, inv["type"], inv["target"])
    except ValidationError as exc:
        return _error(exc.message, 400, field=exc.field)
    _store()["start_runner"](current_app._get_current_object(), new_id)
    return (
        jsonify(
            {
                "id": new_id,
                "status": InvestigationStatus.QUEUED,
                "url": url_for("views.investigation_page", inv_id=new_id),
                "api_url": url_for("api.get_investigation", inv_id=new_id),
                "rerun_of": inv_id,
            }
        ),
        202,
    )


# --------------------------------------------------------------------------- graph
@api_bp.get("/investigations/<inv_id>/graph")
def graph_data(inv_id: str):
    bundle = build_bundle(_settings(), inv_id)
    if bundle is None:
        return _error("Investigation not found.", 404)
    return jsonify(graph.build_graph_data(bundle))


@api_bp.get("/investigations/<inv_id>/graph/html")
def graph_html(inv_id: str):
    settings = _settings()
    bundle = build_bundle(settings, inv_id)
    if bundle is None:
        return _error("Investigation not found.", 404)
    path = graph.ensure_graph_html(settings, inv_id, bundle)
    if path is None:
        return _error("The graph could not be generated for this investigation.", 500)
    try:
        html = path.read_text(encoding="utf-8")
    except OSError:
        return _error("The graph file could not be read.", 500)
    response = Response(html, mimetype="text/html")
    response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------------------------------------------------- reports
@api_bp.get("/investigations/<inv_id>/report.json")
def report_json(inv_id: str):
    bundle = build_bundle(_settings(), inv_id)
    if bundle is None:
        return _error("Investigation not found.", 404)
    report = build_json_report(bundle)
    body = json.dumps(report, indent=2, ensure_ascii=False, default=str)
    disposition = "inline" if request.args.get("inline") else "attachment"
    response = Response(body, mimetype="application/json")
    response.headers["Content-Disposition"] = f'{disposition}; filename="ghosttrace-report-{inv_id}.json"'
    return response


@api_bp.get("/investigations/<inv_id>/report.pdf")
def report_pdf(inv_id: str):
    bundle = build_bundle(_settings(), inv_id)
    if bundle is None:
        return _error("Investigation not found.", 404)
    try:
        pdf = render_pdf_report(bundle)
    except Exception as exc:  # pragma: no cover - defensive
        current_app.logger.error("PDF rendering failed for %s: %s", inv_id, type(exc).__name__)
        return _error("The PDF report could not be generated.", 500)
    disposition = "inline" if request.args.get("inline") else "attachment"
    response = Response(pdf, mimetype="application/pdf")
    response.headers["Content-Disposition"] = f'{disposition}; filename="ghosttrace-report-{inv_id}.pdf"'
    return response
