"""SQLite persistence layer.

Every function opens a short-lived connection (WAL mode, foreign keys on) so
the module is safe to use from the request threads and collector threads.
``sqlite3`` errors are wrapped in :class:`DatabaseError` so callers can return
a clean API error without leaking SQL details.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .models import (
    STATUS_LABELS,
    Finding,
    InvestigationStatus,
    TargetType,
    confidence_label,
    new_id,
    parse_iso,
    to_iso,
    utc_now_iso,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    target TEXT NOT NULL,
    display_target TEXT NOT NULL,
    status TEXT NOT NULL,
    progress_done INTEGER NOT NULL DEFAULT 0,
    progress_total INTEGER NOT NULL DEFAULT 0,
    progress_stage TEXT,
    is_sample INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    assessment_json TEXT,
    limitations_json TEXT,
    correlation_notes_json TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_investigations_status ON investigations(status);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL DEFAULT 0,
    collector TEXT NOT NULL,
    section TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    source TEXT NOT NULL,
    source_url TEXT,
    explanation TEXT,
    evidence_text TEXT,
    confidence REAL,
    confidence_label TEXT,
    raw_json TEXT,
    collected_at TEXT NOT NULL,
    elapsed_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_findings_inv ON findings(investigation_id, seq);

CREATE TABLE IF NOT EXISTS entities (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    label TEXT NOT NULL,
    value TEXT NOT NULL,
    attributes_json TEXT,
    confidence REAL,
    finding_ids_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_entities_inv ON entities(investigation_id);

CREATE TABLE IF NOT EXISTS relationships (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    label TEXT,
    confidence REAL,
    inferred INTEGER NOT NULL DEFAULT 0,
    explanation TEXT,
    finding_ids_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_relationships_inv ON relationships(investigation_id);
"""

ALLOWED_INVESTIGATION_FIELDS = {
    "status",
    "progress_done",
    "progress_total",
    "progress_stage",
    "error",
    "assessment_json",
    "limitations_json",
    "correlation_notes_json",
    "started_at",
    "completed_at",
    "duration_ms",
}


class DatabaseError(RuntimeError):
    """Raised for any SQLite failure after rollback."""


@contextmanager
def connection(db_path: str | Path) -> Iterator[sqlite3.Connection]:
    path = str(db_path)
    try:
        conn = sqlite3.connect(path, timeout=20.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
    except sqlite3.Error as exc:  # pragma: no cover - hard failure to open
        raise DatabaseError(f"Could not open database: {type(exc).__name__}") from exc
    try:
        yield conn
        conn.commit()
    except sqlite3.Error as exc:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise DatabaseError(f"Database operation failed: {type(exc).__name__}") from exc
    except Exception:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass


def init_db(db_path: str | Path) -> None:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with connection(path) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)


def _json_loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return default


# --------------------------------------------------------------------------- investigations
def create_investigation(db_path: str | Path, inv_type: str, target: str, display_target: str | None = None, *, is_sample: bool = False, investigation_id: str | None = None) -> str:
    inv_id = investigation_id or new_id("inv_")
    with connection(db_path) as conn:
        conn.execute(
            """INSERT INTO investigations (id, type, target, display_target, status, progress_done, progress_total, progress_stage, is_sample, created_at)
               VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?)""",
            (inv_id, inv_type, target, display_target or target, InvestigationStatus.QUEUED, "Queued", 1 if is_sample else 0, utc_now_iso()),
        )
    return inv_id


def update_investigation(db_path: str | Path, inv_id: str, **fields: Any) -> None:
    updates = {k: v for k, v in fields.items() if k in ALLOWED_INVESTIGATION_FIELDS}
    if not updates:
        return
    columns = ", ".join(f"{k} = ?" for k in updates)
    with connection(db_path) as conn:
        conn.execute(f"UPDATE investigations SET {columns} WHERE id = ?", (*updates.values(), inv_id))


def set_progress(db_path: str | Path, inv_id: str, *, done: int | None = None, total: int | None = None, stage: str | None = None) -> None:
    fields: dict[str, Any] = {}
    if done is not None:
        fields["progress_done"] = int(done)
    if total is not None:
        fields["progress_total"] = int(total)
    if stage is not None:
        fields["progress_stage"] = stage
    update_investigation(db_path, inv_id, **fields)


def mark_interrupted_investigations(db_path: str | Path) -> int:
    """Fail investigations left queued/running by a previous server process."""
    now = utc_now_iso()
    with connection(db_path) as conn:
        cursor = conn.execute(
            """UPDATE investigations
               SET status = ?, error = COALESCE(error, ?), completed_at = COALESCE(completed_at, ?), progress_stage = ?
               WHERE status IN (?, ?)""",
            (
                InvestigationStatus.FAILED,
                "Investigation was interrupted before completion (the server restarted while it was running). Start a new investigation to retry.",
                now,
                "Interrupted",
                InvestigationStatus.QUEUED,
                InvestigationStatus.RUNNING,
            ),
        )
        return cursor.rowcount


def add_findings(db_path: str | Path, inv_id: str, findings: list[Finding]) -> None:
    if not findings:
        return
    rows = [f.to_row(inv_id) for f in findings]
    with connection(db_path) as conn:
        conn.executemany(
            """INSERT OR REPLACE INTO findings
               (id, investigation_id, seq, collector, section, title, status, source, source_url, explanation, evidence_text,
                confidence, confidence_label, raw_json, collected_at, elapsed_ms)
               VALUES (:id, :investigation_id, :seq, :collector, :section, :title, :status, :source, :source_url, :explanation, :evidence_text,
                       :confidence, :confidence_label, :raw_json, :collected_at, :elapsed_ms)""",
            rows,
        )


def replace_graph(db_path: str | Path, inv_id: str, entities: list[dict[str, Any]], relationships: list[dict[str, Any]]) -> None:
    with connection(db_path) as conn:
        conn.execute("DELETE FROM relationships WHERE investigation_id = ?", (inv_id,))
        conn.execute("DELETE FROM entities WHERE investigation_id = ?", (inv_id,))
        conn.executemany(
            """INSERT INTO entities (id, investigation_id, type, label, value, attributes_json, confidence, finding_ids_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    e["id"], inv_id, e["type"], e["label"], e["value"],
                    json.dumps(e.get("attributes") or {}, ensure_ascii=False, default=str),
                    e.get("confidence"), json.dumps(e.get("finding_ids") or []),
                )
                for e in entities
            ],
        )
        conn.executemany(
            """INSERT INTO relationships (id, investigation_id, source_id, target_id, relation, label, confidence, inferred, explanation, finding_ids_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    r["id"], inv_id, r["source_id"], r["target_id"], r["relation"], r.get("label"),
                    r.get("confidence"), 1 if r.get("inferred") else 0, r.get("explanation"),
                    json.dumps(r.get("finding_ids") or []),
                )
                for r in relationships
            ],
        )


def save_assessment(db_path: str | Path, inv_id: str, assessment: dict[str, Any], limitations: list[str], correlation_notes: list[str] | None = None) -> None:
    update_investigation(
        db_path,
        inv_id,
        assessment_json=json.dumps(assessment, ensure_ascii=False, default=str),
        limitations_json=json.dumps(limitations, ensure_ascii=False),
        correlation_notes_json=json.dumps(correlation_notes or assessment.get("notes") or [], ensure_ascii=False),
    )


def delete_investigation(db_path: str | Path, inv_id: str) -> bool:
    with connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM investigations WHERE id = ?", (inv_id,))
        return cursor.rowcount > 0


# --------------------------------------------------------------------------- reads
def _row_to_investigation(row: sqlite3.Row) -> dict[str, Any]:
    total = int(row["progress_total"] or 0)
    done = int(row["progress_done"] or 0)
    percent = round(100.0 * done / total, 1) if total else (100.0 if row["status"] == InvestigationStatus.COMPLETED else 0.0)
    return {
        "id": row["id"],
        "type": row["type"],
        "target": row["target"],
        "display_target": row["display_target"],
        "status": row["status"],
        "is_sample": bool(row["is_sample"]),
        "error": row["error"],
        "progress": {
            "done": done,
            "total": total,
            "percent": min(percent, 100.0),
            "stage": row["progress_stage"] or "",
        },
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "completed_at": row["completed_at"],
        "duration_ms": row["duration_ms"],
        "assessment": _json_loads(row["assessment_json"], None),
        "limitations": _json_loads(row["limitations_json"], []),
        "correlation_notes": _json_loads(row["correlation_notes_json"], []),
    }


def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "seq": row["seq"],
        "collector": row["collector"],
        "section": row["section"],
        "title": row["title"],
        "status": row["status"],
        "status_label": STATUS_LABELS.get(row["status"], row["status"]),
        "source": row["source"],
        "source_url": row["source_url"],
        "explanation": row["explanation"] or "",
        "evidence": row["evidence_text"] or "",
        "confidence": row["confidence"],
        "confidence_label": row["confidence_label"] or confidence_label(row["confidence"]),
        "raw": _json_loads(row["raw_json"], {}),
        "collected_at": row["collected_at"],
        "elapsed_ms": row["elapsed_ms"],
    }


def _row_to_entity(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "type": row["type"],
        "label": row["label"],
        "value": row["value"],
        "attributes": _json_loads(row["attributes_json"], {}),
        "confidence": row["confidence"],
        "confidence_label": confidence_label(row["confidence"]),
        "finding_ids": _json_loads(row["finding_ids_json"], []),
    }


def _row_to_relationship(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "source_id": row["source_id"],
        "target_id": row["target_id"],
        "relation": row["relation"],
        "label": row["label"] or row["relation"],
        "confidence": row["confidence"],
        "confidence_label": confidence_label(row["confidence"]),
        "inferred": bool(row["inferred"]),
        "explanation": row["explanation"] or "",
        "finding_ids": _json_loads(row["finding_ids_json"], []),
    }


def get_investigation(db_path: str | Path, inv_id: str) -> dict[str, Any] | None:
    with connection(db_path) as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone()
    return _row_to_investigation(row) if row else None


def get_findings(db_path: str | Path, inv_id: str) -> list[dict[str, Any]]:
    with connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM findings WHERE investigation_id = ? ORDER BY seq, collected_at", (inv_id,)).fetchall()
    return [_row_to_finding(r) for r in rows]


def get_finding_models(db_path: str | Path, inv_id: str) -> list[Finding]:
    """Return findings as :class:`Finding` objects (used by correlation)."""
    models: list[Finding] = []
    for f in get_findings(db_path, inv_id):
        models.append(
            Finding(
                id=f["id"], collector=f["collector"], section=f["section"], title=f["title"], status=f["status"],
                source=f["source"], source_url=f["source_url"], explanation=f["explanation"], evidence=f["evidence"],
                confidence=f["confidence"], raw=f["raw"], collected_at=f["collected_at"], elapsed_ms=f["elapsed_ms"], seq=f["seq"],
            )
        )
    return models


def get_entities(db_path: str | Path, inv_id: str) -> list[dict[str, Any]]:
    with connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM entities WHERE investigation_id = ? ORDER BY rowid", (inv_id,)).fetchall()
    return [_row_to_entity(r) for r in rows]


def get_relationships(db_path: str | Path, inv_id: str) -> list[dict[str, Any]]:
    with connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM relationships WHERE investigation_id = ? ORDER BY rowid", (inv_id,)).fetchall()
    return [_row_to_relationship(r) for r in rows]


def list_investigations(
    db_path: str | Path,
    *,
    limit: int = 25,
    offset: int = 0,
    q: str | None = None,
    inv_type: str | None = None,
    status: str | None = None,
    include_sample: bool = True,
) -> tuple[list[dict[str, Any]], int]:
    where: list[str] = []
    params: list[Any] = []
    if not include_sample:
        where.append("is_sample = 0")
    if q:
        where.append("target LIKE ? ESCAPE '\\'")
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        params.append(f"%{escaped}%")
    if inv_type:
        where.append("type = ?")
        params.append(inv_type)
    if status:
        where.append("status = ?")
        params.append(status)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    with connection(db_path) as conn:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM investigations{clause}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM investigations{clause} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
            (*params, int(limit), int(offset)),
        ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        inv = _row_to_investigation(row)
        assessment = inv.get("assessment") or {}
        evidence = assessment.get("evidence_confidence") or {}
        completeness = assessment.get("information_completeness") or {}
        exposure = assessment.get("exposure") or {}
        footprint = assessment.get("footprint") or {}
        items.append(
            {
                "id": inv["id"],
                "type": inv["type"],
                "target": inv["target"],
                "display_target": inv["display_target"],
                "status": inv["status"],
                "is_sample": inv["is_sample"],
                "error": inv["error"],
                "progress": inv["progress"],
                "created_at": inv["created_at"],
                "completed_at": inv["completed_at"],
                "duration_ms": inv["duration_ms"],
                "evidence_confidence": evidence.get("score"),
                "evidence_label": evidence.get("label"),
                "completeness": completeness.get("score"),
                "completeness_label": completeness.get("label"),
                "exposure_total": exposure.get("total"),
                "exposure_counts": exposure.get("counts"),
                "confirmed_profiles": footprint.get("confirmed_profiles"),
            }
        )
    return items, int(total)


def get_stats(db_path: str | Path) -> dict[str, Any]:
    """Dashboard statistics for LIVE (non-sample) investigations only."""
    with connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM investigations WHERE is_sample = 0").fetchall()
        sample_count = conn.execute("SELECT COUNT(*) AS c FROM investigations WHERE is_sample = 1").fetchone()["c"]
        profile_row = conn.execute(
            """SELECT COUNT(*) AS c FROM findings f JOIN investigations i ON i.id = f.investigation_id
               WHERE i.is_sample = 0 AND f.section = 'profiles' AND f.status = 'confirmed'"""
        ).fetchone()
    total = len(rows)
    completed = [r for r in rows if r["status"] == InvestigationStatus.COMPLETED]
    failed = sum(1 for r in rows if r["status"] == InvestigationStatus.FAILED)
    active = sum(1 for r in rows if r["status"] in (InvestigationStatus.QUEUED, InvestigationStatus.RUNNING))
    by_type = {t: 0 for t in TargetType.values()}
    evidence_scores: list[float] = []
    completeness_scores: list[float] = []
    exposure_total = 0
    exposure_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    domains_analyzed = 0
    breaches_found = 0
    for row in completed:
        inv = _row_to_investigation(row)
        by_type[inv["type"]] = by_type.get(inv["type"], 0) + 1
        if inv["type"] == TargetType.DOMAIN:
            domains_analyzed += 1
        assessment = inv.get("assessment") or {}
        ev = assessment.get("evidence_confidence") or {}
        co = assessment.get("information_completeness") or {}
        ex = assessment.get("exposure") or {}
        if isinstance(ev.get("score"), (int, float)) and ev.get("findings_counted"):
            evidence_scores.append(float(ev["score"]))
        if isinstance(co.get("score"), (int, float)):
            completeness_scores.append(float(co["score"]))
        exposure_total += int(ex.get("total") or 0)
        for key, value in (ex.get("counts") or {}).items():
            exposure_counts[key] = exposure_counts.get(key, 0) + int(value or 0)
        breaches_found += int((assessment.get("footprint") or {}).get("breaches_found") or 0)
    return {
        "total_investigations": total,
        "completed": len(completed),
        "failed": failed,
        "active": active,
        "by_type": by_type,
        "confirmed_profiles": int(profile_row["c"] or 0),
        "domains_analyzed": domains_analyzed,
        "exposure_indicators": exposure_total,
        "exposure_counts": exposure_counts,
        "breaches_found": breaches_found,
        "avg_evidence_confidence": round(sum(evidence_scores) / len(evidence_scores), 1) if evidence_scores else None,
        "avg_completeness": round(sum(completeness_scores) / len(completeness_scores), 1) if completeness_scores else None,
        "sample_count": int(sample_count),
    }


def count_findings(db_path: str | Path, inv_id: str) -> int:
    with connection(db_path) as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM findings WHERE investigation_id = ?", (inv_id,)).fetchone()
    return int(row["c"] or 0)
