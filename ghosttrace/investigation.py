"""Investigation orchestration: plan collectors, run them, correlate, assess.

Collectors run concurrently in a small thread pool. Each task result is
persisted immediately and the progress counters are updated, so the UI can show
findings progressively while the investigation is still running.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import db, graph, scoring
from .collectors.base import CollectorContext, CollectorTask, collector_error_finding
from .collectors.domain import build_domain_tasks
from .collectors.email import build_email_tasks
from .collectors.username import build_username_tasks
from .config import Settings
from .correlation import correlate
from .models import (
    Finding,
    FindingStatus,
    InvestigationStatus,
    TargetType,
    new_id,
    parse_iso,
    utc_now,
    utc_now_iso,
)
from .report import build_bundle
from .validation import ValidationError, validate_target

logger = logging.getLogger("ghosttrace.investigation")


# --------------------------------------------------------------------------- task planning
def build_tasks(ctx: CollectorContext, inv_type: str, target: str) -> list[CollectorTask]:
    if inv_type == TargetType.USERNAME:
        return build_username_tasks(ctx, target)
    if inv_type == TargetType.EMAIL:
        return build_email_tasks(ctx, target)
    if inv_type == TargetType.DOMAIN:
        return build_domain_tasks(ctx, target)
    raise ValueError(f"Unsupported investigation type: {inv_type}")


def _run_task(ctx: CollectorContext, task: CollectorTask) -> list[Finding]:
    """Execute one collector task; never raises."""
    started = time.monotonic()
    try:
        findings = task.run(ctx) or []
    except Exception as exc:  # collector failure becomes an explicit error finding
        logger.warning("Collector %s raised %s", task.key, type(exc).__name__)
        findings = [collector_error_finding(task, exc, ctx.now_iso())]
    elapsed = int((time.monotonic() - started) * 1000)
    normalised: list[Finding] = []
    for item in findings:
        if not isinstance(item, Finding):
            continue
        item.collector = task.key
        item.section = task.section
        if item.elapsed_ms is None:
            item.elapsed_ms = elapsed
        normalised.append(item)
    if not normalised:
        normalised = [
            Finding(
                collector=task.key, section=task.section, title=f"{task.title} — no observations",
                status=FindingStatus.INFORMATIONAL, source="GhostTrace collector",
                explanation="The collector completed without returning any observation.", evidence="", confidence=None,
                raw={}, collected_at=ctx.now_iso(), elapsed_ms=elapsed,
            )
        ]
    return normalised


# --------------------------------------------------------------------------- creation
def create_investigation(settings: Settings, inv_type: str, value: str, *, is_sample: bool = False) -> str:
    """Validate input and persist a queued investigation. Raises ValidationError."""
    if inv_type not in TargetType.values():
        raise ValidationError("Investigation type must be one of: username, email, domain.", field="type")
    normalized = validate_target(inv_type, value)
    display = normalized
    return db.create_investigation(settings.db_path, inv_type, normalized, display, is_sample=is_sample)


def start_investigation_async(app, inv_id: str) -> None:
    """Start an investigation in a daemon thread (used by the REST API)."""
    settings: Settings = app.extensions["ghosttrace"]["settings"]
    thread = threading.Thread(target=run_investigation, args=(settings, inv_id), name=f"gt-{inv_id}", daemon=True)
    thread.start()


# --------------------------------------------------------------------------- pipeline
def finalize_investigation(settings: Settings, inv_id: str, ctx: CollectorContext | None = None, started_monotonic: float | None = None) -> dict:
    """Correlate findings, persist graph + assessment and mark completed."""
    inv = db.get_investigation(settings.db_path, inv_id)
    if not inv:
        raise ValueError("Investigation not found")
    ctx = ctx or CollectorContext(settings=settings)
    findings = db.get_finding_models(settings.db_path, inv_id)
    correlation = correlate(inv["type"], inv["target"], findings)

    key_to_id: dict[str, str] = {}
    entity_rows: list[dict] = []
    for draft in correlation.entities:
        entity_id = new_id("ent_")
        key_to_id[draft.key] = entity_id
        entity_rows.append(
            {
                "id": entity_id,
                "type": draft.type,
                "label": draft.label,
                "value": draft.value,
                "attributes": draft.attributes,
                "confidence": draft.confidence,
                "finding_ids": draft.finding_ids,
            }
        )
    relation_rows: list[dict] = []
    for rel in correlation.relationships:
        source_id = key_to_id.get(rel.source_key)
        target_id = key_to_id.get(rel.target_key)
        if not source_id or not target_id:
            continue
        relation_rows.append(
            {
                "id": new_id("rel_"),
                "source_id": source_id,
                "target_id": target_id,
                "relation": rel.relation,
                "label": rel.label,
                "confidence": rel.confidence,
                "inferred": rel.inferred,
                "explanation": rel.explanation,
                "finding_ids": rel.finding_ids,
            }
        )
    db.replace_graph(settings.db_path, inv_id, entity_rows, relation_rows)

    assessment = scoring.assess(
        inv["type"], inv["target"], findings, entity_rows, relation_rows, settings,
        is_sample=inv["is_sample"], notes=correlation.notes,
    )
    limitations = scoring.build_limitations(inv["type"], findings, settings, is_sample=inv["is_sample"])
    db.save_assessment(settings.db_path, inv_id, assessment, limitations, correlation.notes)

    completed_at = utc_now_iso()
    if started_monotonic is not None:
        duration_ms = int((time.monotonic() - started_monotonic) * 1000)
    else:
        started_dt = parse_iso(inv.get("started_at") or inv.get("created_at"))
        duration_ms = int((utc_now() - started_dt).total_seconds() * 1000) if started_dt else None
    db.update_investigation(
        settings.db_path, inv_id,
        status=InvestigationStatus.COMPLETED,
        completed_at=completed_at,
        duration_ms=duration_ms,
        error=None,
        progress_done=inv["progress"]["total"],
        progress_stage="Completed",
    )

    try:
        bundle = build_bundle(settings, inv_id)
        if bundle is not None:
            graph.write_graph_html(settings, inv_id, bundle)
    except Exception as exc:  # graph rendering must never fail an investigation
        logger.warning("Graph rendering failed for %s: %s", inv_id, type(exc).__name__)
    return build_bundle(settings, inv_id) or {}


def run_investigation(settings: Settings, inv_id: str, ctx: CollectorContext | None = None) -> dict | None:
    """Execute an investigation end-to-end. Safe to run in a background thread."""
    inv = db.get_investigation(settings.db_path, inv_id)
    if not inv:
        logger.warning("Investigation %s not found", inv_id)
        return None
    ctx = ctx or CollectorContext(settings=settings)
    inv_type, target = inv["type"], inv["target"]
    started_monotonic = time.monotonic()
    db.update_investigation(
        settings.db_path, inv_id,
        status=InvestigationStatus.RUNNING, started_at=utc_now_iso(), error=None, progress_stage="Planning collectors",
    )
    logger.info("Investigation %s started (type=%s)", inv_id, inv_type)
    try:
        tasks = build_tasks(ctx, inv_type, target)
        db.set_progress(settings.db_path, inv_id, done=0, total=len(tasks), stage=f"0 of {len(tasks)} collectors finished")
        if tasks:
            workers = max(1, min(settings.max_workers, len(tasks)))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="gt-collect") as pool:
                future_map = {pool.submit(_run_task, ctx, task): task for task in tasks}
                completed = 0
                for future in as_completed(future_map):
                    task = future_map[future]
                    try:
                        findings = future.result()
                    except Exception as exc:  # pragma: no cover - _run_task never raises
                        logger.warning("Task %s failed in %s", task.key, type(exc).__name__)
                        findings = [collector_error_finding(task, exc, ctx.now_iso())]
                    for index, finding in enumerate(findings):
                        finding.collector = task.key
                        finding.section = task.section
                        finding.seq = task.order * 100 + index
                    try:
                        db.add_findings(settings.db_path, inv_id, findings)
                    except db.DatabaseError as exc:
                        logger.error("Could not persist findings for %s: %s", inv_id, type(exc).__name__)
                    completed += 1
                    db.set_progress(
                        settings.db_path, inv_id, done=completed,
                        stage=f"{task.title} — done ({completed}/{len(tasks)})",
                    )
        return finalize_investigation(settings, inv_id, ctx=ctx, started_monotonic=started_monotonic)
    except Exception as exc:
        logger.exception("Investigation %s failed: %s", inv_id, type(exc).__name__)
        try:
            db.update_investigation(
                settings.db_path, inv_id,
                status=InvestigationStatus.FAILED,
                error=f"Investigation failed ({type(exc).__name__}). Check the application log for details, then re-run the investigation.",
                completed_at=utc_now_iso(),
                duration_ms=int((time.monotonic() - started_monotonic) * 1000),
                progress_stage="Failed",
            )
        except db.DatabaseError:
            logger.error("Could not record failure for investigation %s", inv_id)
        return build_bundle(settings, inv_id)
