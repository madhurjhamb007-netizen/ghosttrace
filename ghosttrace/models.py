"""Shared data models, enums and small helpers used across GhostTrace."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


# --------------------------------------------------------------------------- time
def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    """Format a datetime as ISO-8601 UTC with a trailing Z."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_iso() -> str:
    return to_iso(utc_now())


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        cleaned = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, AttributeError):
        return None


def new_id(prefix: str = "") -> str:
    token = uuid.uuid4().hex[:16]
    return f"{prefix}{token}" if prefix else token


# ------------------------------------------------------------------------- enums
class TargetType(str):
    USERNAME = "username"
    EMAIL = "email"
    DOMAIN = "domain"

    @classmethod
    def values(cls) -> tuple[str, ...]:
        return (cls.USERNAME, cls.EMAIL, cls.DOMAIN)


class InvestigationStatus(str):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"

    @classmethod
    def values(cls) -> tuple[str, ...]:
        return (cls.QUEUED, cls.RUNNING, cls.COMPLETED, cls.FAILED)


class FindingStatus(str):
    CONFIRMED = "confirmed"
    UNAVAILABLE = "unavailable"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"
    NOT_CONFIGURED = "not_configured"
    INFORMATIONAL = "informational"

    @classmethod
    def values(cls) -> tuple[str, ...]:
        return (
            cls.CONFIRMED,
            cls.UNAVAILABLE,
            cls.INCONCLUSIVE,
            cls.ERROR,
            cls.NOT_CONFIGURED,
            cls.INFORMATIONAL,
        )


#: Human-readable labels used by templates and reports.
STATUS_LABELS = {
    FindingStatus.CONFIRMED: "Confirmed",
    FindingStatus.UNAVAILABLE: "Unavailable / Not found",
    FindingStatus.INCONCLUSIVE: "Inconclusive",
    FindingStatus.ERROR: "Collector error",
    FindingStatus.NOT_CONFIGURED: "Not configured",
    FindingStatus.INFORMATIONAL: "Informational",
}

#: Which statuses count as "definitive" evidence produced by a collector.
DECISIVE_STATUSES = {FindingStatus.CONFIRMED, FindingStatus.UNAVAILABLE}
#: Statuses where a collector ran and produced a usable observation.
RAN_STATUSES = {
    FindingStatus.CONFIRMED,
    FindingStatus.UNAVAILABLE,
    FindingStatus.INCONCLUSIVE,
    FindingStatus.INFORMATIONAL,
}

#: Display grouping used on the investigation page and in reports.
STATUS_GROUPS = {
    "confirmed": {
        "title": "Confirmed findings",
        "subtitle": "Observed directly in public sources with supporting evidence.",
        "statuses": [FindingStatus.CONFIRMED],
    },
    "negative": {
        "title": "Unavailable / not found",
        "subtitle": "The source was checked and the item was not present.",
        "statuses": [FindingStatus.UNAVAILABLE],
    },
    "unresolved": {
        "title": "Inconclusive, not collected or failed",
        "subtitle": "No definitive conclusion could be reached. These are information gaps, not negative findings.",
        "statuses": [
            FindingStatus.INCONCLUSIVE,
            FindingStatus.INFORMATIONAL,
            FindingStatus.NOT_CONFIGURED,
            FindingStatus.ERROR,
        ],
    },
}


def confidence_label(score: float | None) -> str:
    """Map a numeric confidence score to a qualitative label."""
    if score is None:
        return "n/a"
    if score >= 80:
        return "High"
    if score >= 55:
        return "Medium"
    if score > 0:
        return "Low"
    return "n/a"


# ------------------------------------------------------------------------- models
@dataclass
class Finding:
    """A single, evidence-backed observation produced by a collector."""

    collector: str
    section: str
    title: str
    status: str
    source: str
    explanation: str
    evidence: str = ""
    confidence: float | None = None
    source_url: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    collected_at: str = field(default_factory=utc_now_iso)
    elapsed_ms: int | None = None
    seq: int = 0
    id: str = field(default_factory=lambda: new_id("f_"))

    def __post_init__(self) -> None:
        if self.confidence is not None:
            self.confidence = round(max(0.0, min(100.0, float(self.confidence))), 1)

    @property
    def confidence_label(self) -> str:
        return confidence_label(self.confidence)

    def to_row(self, investigation_id: str) -> dict:
        import json

        return {
            "id": self.id,
            "investigation_id": investigation_id,
            "seq": self.seq,
            "collector": self.collector,
            "section": self.section,
            "title": self.title,
            "status": self.status,
            "source": self.source,
            "source_url": self.source_url,
            "explanation": self.explanation,
            "evidence_text": self.evidence,
            "confidence": self.confidence,
            "confidence_label": self.confidence_label,
            "raw_json": json.dumps(self.raw, ensure_ascii=False, default=str),
            "collected_at": self.collected_at,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class EntityDraft:
    """Correlation-stage entity before persistence."""

    key: str
    type: str
    label: str
    value: str
    attributes: dict[str, Any] = field(default_factory=dict)
    confidence: float | None = None
    finding_ids: list[str] = field(default_factory=list)
    collectors: list[str] = field(default_factory=list)


@dataclass
class RelationDraft:
    """Correlation-stage relationship before persistence."""

    source_key: str
    target_key: str
    relation: str
    label: str
    confidence: float | None
    inferred: bool
    explanation: str
    finding_ids: list[str] = field(default_factory=list)
