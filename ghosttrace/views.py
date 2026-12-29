"""Server-rendered HTML pages (dashboard, investigation workspace, graph, reports)."""
from __future__ import annotations

from flask import Blueprint, abort, current_app, make_response, render_template, request

from . import db
from .models import InvestigationStatus, TargetType
from .report import build_bundle, build_json_report

views_bp = Blueprint("views", __name__)


def _settings():
    return current_app.extensions["ghosttrace"]["settings"]


def _base_context(nav: str) -> dict:
    settings = _settings()
    return {
        "nav_active": nav,
        "integrations": settings.integration_status(),
    }


@views_bp.get("/")
def dashboard():
    settings = _settings()
    stats = db.get_stats(settings.db_path)
    recent, _ = db.list_investigations(settings.db_path, limit=6)
    ctx = _base_context("overview")
    ctx.update({"stats": stats, "recent": recent, "page_title": "Overview"})
    return render_template("dashboard.html", **ctx)


@views_bp.get("/investigate")
def investigate():
    ctx = _base_context("investigate")
    ctx.update({"page_title": "New Investigation"})
    return render_template("new_investigation.html", **ctx)


@views_bp.get("/history")
def history():
    settings = _settings()
    q = (request.args.get("q") or "").strip()[:120]
    inv_type = request.args.get("type") or ""
    status = request.args.get("status") or ""
    if inv_type not in TargetType.values():
        inv_type = ""
    if status not in InvestigationStatus.values():
        status = ""
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    limit = 20
    items, total = db.list_investigations(
        settings.db_path, limit=limit, offset=(page - 1) * limit, q=q or None,
        inv_type=inv_type or None, status=status or None, include_sample=True,
    )
    pages = max(1, (total + limit - 1) // limit)
    ctx = _base_context("history")
    ctx.update(
        {
            "items": items, "total": total, "page": page, "pages": pages, "q": q,
            "filter_type": inv_type, "filter_status": status, "page_title": "Investigation History",
        }
    )
    return render_template("history.html", **ctx)


@views_bp.get("/investigations/<inv_id>")
def investigation_page(inv_id: str):
    settings = _settings()
    bundle = build_bundle(settings, inv_id)
    if bundle is None:
        abort(404)
    inv = bundle["investigation"]
    ctx = _base_context("history")
    ctx.update(
        {
            "bundle": bundle, "inv": inv, "inv_id": inv_id,
            "page_title": inv["display_target"] if inv["is_sample"] else inv["target"],
            "meta_refresh": False,
        }
    )
    return render_template("investigation.html", **ctx)


@views_bp.get("/graph")
def graph_page():
    settings = _settings()
    items, _ = db.list_investigations(settings.db_path, limit=100, status=InvestigationStatus.COMPLETED)
    selected = request.args.get("investigation")
    selected_item = next((i for i in items if i["id"] == selected), None)
    if selected_item is None and items:
        selected_item = items[0]
    ctx = _base_context("graph")
    ctx.update({"items": items, "selected": selected_item, "page_title": "Intelligence Graph"})
    return render_template("graph.html", **ctx)


@views_bp.get("/reports")
def reports_page():
    settings = _settings()
    items, _ = db.list_investigations(settings.db_path, limit=100, status=InvestigationStatus.COMPLETED)
    ctx = _base_context("reports")
    ctx.update({"items": items, "page_title": "Reports"})
    return render_template("reports.html", **ctx)


@views_bp.get("/reports/<inv_id>")
def report_preview(inv_id: str):
    settings = _settings()
    bundle = build_bundle(settings, inv_id)
    if bundle is None:
        abort(404)
    report = build_json_report(bundle)
    ctx = _base_context("reports")
    ctx.update({"report": report, "bundle": bundle, "inv": bundle["investigation"], "page_title": "Report Preview"})
    return render_template("report_preview.html", **ctx)
