"""Intelligence report generation: bundle assembly, JSON export and PDF export."""
from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from . import db
from .config import APP_NAME, VERSION, Settings
from .models import (
    STATUS_GROUPS,
    STATUS_LABELS,
    FindingStatus,
    TargetType,
    confidence_label,
    utc_now_iso,
)

SECTION_TITLES = {
    "profiles": "Public profiles",
    "email": "Email address & provider",
    "dns": "DNS records & email authentication",
    "registration": "Domain registration (RDAP)",
    "web": "Public website metadata",
    "tls": "TLS certificate",
    "breach": "Breach exposure",
}
SECTION_ORDER = ["profiles", "email", "dns", "registration", "web", "tls", "breach"]

TYPE_LABELS = {TargetType.USERNAME: "Username", TargetType.EMAIL: "Email address", TargetType.DOMAIN: "Domain"}

DISCLAIMER = (
    "GhostTrace reports describe publicly observable digital footprints and potential exposure indicators collected from legitimate, "
    "publicly accessible sources. They are not a risk score, security verdict, background check or assessment of any person's intent or character. "
    "Footprint size is not treated as maliciousness. Relationships show technical associations only and do not establish common ownership or identity."
)

SAMPLE_NOTICE = (
    "SAMPLE DATA — This report was generated from a synthetic demonstration dataset. It is NOT live intelligence and does not describe any real "
    "account, person, domain or breach."
)


# ============================================================================
# Bundle assembly
# ============================================================================
def derive_sources(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for f in findings:
        key = (f.get("source") or "Unknown source", f.get("source_url") or "")
        entry = grouped.get(key)
        if entry is None:
            entry = {
                "name": key[0],
                "url": key[1] or None,
                "finding_count": 0,
                "statuses": set(),
                "last_collected_at": f.get("collected_at"),
            }
            grouped[key] = entry
        entry["finding_count"] += 1
        entry["statuses"].add(f.get("status") or "")
        collected = f.get("collected_at") or ""
        if collected > (entry["last_collected_at"] or ""):
            entry["last_collected_at"] = collected
    sources = []
    for entry in grouped.values():
        entry["statuses"] = sorted(entry["statuses"])
        entry["status_labels"] = [STATUS_LABELS.get(s, s) for s in entry["statuses"]]
        sources.append(entry)
    sources.sort(key=lambda s: (-s["finding_count"], s["name"].lower()))
    return sources


def build_bundle(settings: Settings, inv_id: str) -> dict[str, Any] | None:
    """Assemble everything known about an investigation into one JSON-safe dict."""
    inv = db.get_investigation(settings.db_path, inv_id)
    if not inv:
        return None
    findings = db.get_findings(settings.db_path, inv_id)
    entities = db.get_entities(settings.db_path, inv_id)
    relationships = db.get_relationships(settings.db_path, inv_id)
    sources = derive_sources(findings)
    assessment = inv.get("assessment") or {}
    return {
        "investigation": inv,
        "assessment": assessment,
        "findings": findings,
        "entities": entities,
        "relationships": relationships,
        "sources": sources,
        "limitations": inv.get("limitations") or [],
        "correlation_notes": inv.get("correlation_notes") or [],
        "is_sample": inv["is_sample"],
        "status_groups": STATUS_GROUPS,
        "section_titles": SECTION_TITLES,
    }


# ============================================================================
# Summary text
# ============================================================================
def _counts_phrase(counts: dict[str, int]) -> str:
    parts = [f"{counts.get('confirmed', 0)} confirmed", f"{counts.get('unavailable', 0)} not found/unavailable"]
    if counts.get("inconclusive"):
        parts.append(f"{counts['inconclusive']} inconclusive")
    if counts.get("error"):
        parts.append(f"{counts['error']} failed")
    if counts.get("not_configured"):
        parts.append(f"{counts['not_configured']} not configured")
    if counts.get("informational"):
        parts.append(f"{counts['informational']} informational")
    return ", ".join(parts)


def build_summary(bundle: dict[str, Any]) -> str:
    inv = bundle["investigation"]
    findings = bundle["findings"]
    assessment = bundle.get("assessment") or {}
    counts = assessment.get("status_counts") or {}
    target = inv["target"]
    inv_type = inv["type"]
    prefix = "SAMPLE DATA — " if inv.get("is_sample") else ""

    if inv_type == TargetType.USERNAME:
        profiles = [f for f in findings if f["section"] == "profiles"]
        confirmed = [f for f in profiles if f["status"] == FindingStatus.CONFIRMED]
        lines = [
            f"The username '{target}' was checked against {len(profiles)} public platforms: "
            f"{len(confirmed)} public profile(s) confirmed, "
            f"{sum(1 for f in profiles if f['status'] == FindingStatus.UNAVAILABLE)} platform(s) reported no profile, "
            f"{sum(1 for f in profiles if f['status'] == FindingStatus.INCONCLUSIVE)} check(s) were inconclusive and "
            f"{sum(1 for f in profiles if f['status'] == FindingStatus.ERROR)} failed."
        ]
        if confirmed:
            names = [(f.get("raw") or {}).get("platform_key", f["title"]) for f in confirmed]
            lines.append("Confirmed on: " + ", ".join(str(n) for n in names) + ".")
    elif inv_type == TargetType.EMAIL:
        provider = next((f for f in findings if f["collector"] == "email:provider"), None)
        lines = []
        if provider and provider["status"] == FindingStatus.CONFIRMED:
            raw = provider.get("raw") or {}
            if raw.get("organization"):
                lines.append(
                    f"The email domain belongs to {raw.get('organization')}"
                    + (f" ({raw.get('provider')})" if raw.get("provider") else "")
                    + (" — a well-known consumer email provider." if raw.get("kind") == "free_provider" else " — identified from public MX infrastructure.")
                )
            else:
                lines.append("The email address uses a custom domain whose mail provider was not identified from the reference table.")
        else:
            lines.append("The email address syntax is valid; the provider could not be conclusively identified.")
        breach = next((f for f in findings if f["section"] == "breach"), None)
        if breach is None:
            lines.append("Breach exposure was not checked.")
        elif breach["status"] == FindingStatus.NOT_CONFIGURED:
            lines.append("Breach exposure was NOT checked because no authorized breach API key is configured (information gap, not a clean result).")
        elif breach["status"] == FindingStatus.CONFIRMED:
            raw = breach.get("raw") or {}
            if raw.get("found"):
                lines.append(f"Breach exposure: the address appears in {raw.get('breach_count', len(raw.get('breaches') or []))} public breach record(s) reported by {raw.get('provider_label') or raw.get('provider')}.")
            else:
                lines.append(f"Breach exposure: no records found via {raw.get('provider_label') or raw.get('provider')}.")
        else:
            lines.append(f"Breach exposure check did not complete ({breach['status'].replace('_', ' ')}).")
        lines.append("No mailbox access, login attempt or password-recovery enumeration was performed.")
    elif inv_type == TargetType.DOMAIN:
        def _raw(collector: str) -> dict:
            f = next((x for x in findings if x["collector"] == collector), None)
            return (f.get("raw") or {}) if f else {}

        a_raw = _raw("dns:a")
        a_count = len(a_raw.get("records") or []) if a_raw.get("dns_status") == "ok" else 0
        ns_raw = _raw("dns:ns")
        ns_count = len(ns_raw.get("records") or []) if ns_raw.get("dns_status") == "ok" else 0
        mx_raw = _raw("dns:mx")
        mx_count = len(mx_raw.get("records") or []) if mx_raw.get("dns_status") == "ok" else 0
        rdap_registrar = next((f for f in findings if f["collector"] == "rdap" and (f.get("raw") or {}).get("kind") == "registrar"), None)
        lines = [
            f"The domain '{target}' resolves to {a_count} IPv4 address(es) with {ns_count} authoritative nameserver(s) and {mx_count} mail exchanger(s) in public DNS."
        ]
        if rdap_registrar and rdap_registrar["status"] == FindingStatus.CONFIRMED:
            raw = rdap_registrar.get("raw") or {}
            life = next((f for f in findings if f["collector"] == "rdap" and (f.get("raw") or {}).get("kind") == "lifecycle"), None)
            line = f"RDAP lists '{raw.get('registrar')}' as the registrar"
            if life and (life.get("raw") or {}).get("registered"):
                line += f", with the registration created on {str((life.get('raw') or {}).get('registered'))[:10]}"
            lines.append(line + ".")
        else:
            lines.append("No registrar record was retrieved from RDAP.")
        spf = _raw("dns:spf")
        dmarc = _raw("dns:dmarc")
        dnssec = _raw("dns:dnssec")
        posture = []
        posture.append("SPF published" if spf.get("present") else "no SPF record")
        posture.append(f"DMARC published (p={dmarc.get('policy')})" if dmarc.get("present") else "no DMARC record")
        if dnssec.get("state"):
            posture.append("DNSSEC validated" if dnssec.get("validated") else "DNSSEC signed (unvalidated)" if dnssec.get("signed") else "DNSSEC not detected" if dnssec.get("state") == "unsigned" else "DNSSEC status unknown")
        lines.append("Email/DNS posture: " + ", ".join(posture) + ".")
        tls = next((f for f in findings if f["collector"] == "tls" and f["status"] == FindingStatus.CONFIRMED), None)
        if tls:
            tr = tls.get("raw") or {}
            if tr.get("status") == "ok":
                lines.append(
                    f"TLS on port 443: certificate issued by {tr.get('issuer_org') or tr.get('issuer_cn') or 'unknown issuer'}, "
                    + ("trusted" if tr.get("trusted") else "NOT trusted")
                    + (f", expiring in {tr.get('days_remaining')} day(s)." if tr.get("days_remaining") is not None else ".")
                )
        web = next((f for f in findings if f["collector"] == "web" and f["status"] == FindingStatus.CONFIRMED), None)
        if web:
            meta = (web.get("raw") or {}).get("meta") or {}
            title = meta.get("title") or meta.get("og_title")
            if title:
                lines.append(f"Homepage title: '{title}'.")
    else:
        lines = [f"Target '{target}' ({inv_type})."]

    evidence = assessment.get("evidence_confidence") or {}
    completeness = assessment.get("information_completeness") or {}
    exposure = assessment.get("exposure") or {}
    lines.append(
        f"Findings: {_counts_phrase(counts)}. Evidence confidence: {evidence.get('label', 'n/a')} ({evidence.get('score', 0)}/100); "
        f"information completeness: {completeness.get('label', 'n/a')} ({completeness.get('score', 0)}%)."
    )
    if exposure.get("summary"):
        lines.append(exposure["summary"])
    return prefix + " ".join(lines)


# ============================================================================
# JSON report
# ============================================================================
def _decorate_finding(f: dict[str, Any]) -> dict[str, Any]:
    item = dict(f)
    item["status_label"] = STATUS_LABELS.get(item.get("status"), item.get("status"))
    item["confidence_label"] = item.get("confidence_label") or confidence_label(item.get("confidence"))
    return item


def build_json_report(bundle: dict[str, Any], generated_at: str | None = None) -> dict[str, Any]:
    inv = bundle["investigation"]
    findings = [_decorate_finding(f) for f in bundle.get("findings") or []]
    sections: list[dict[str, Any]] = []
    for section in SECTION_ORDER:
        items = [f for f in findings if f.get("section") == section]
        if not items:
            continue
        sections.append(
            {
                "key": section,
                "title": SECTION_TITLES.get(section, section),
                "groups": [
                    {
                        "key": group_key,
                        "title": group["title"],
                        "findings": [f for f in items if f.get("status") in group["statuses"]],
                    }
                    for group_key, group in STATUS_GROUPS.items()
                ],
                "findings": items,
            }
        )
    # Any findings in sections outside the known order
    known = set(SECTION_ORDER)
    extras = [f for f in findings if f.get("section") not in known]
    if extras:
        sections.append({"key": "other", "title": "Other findings", "groups": [{"key": "confirmed", "title": "Findings", "findings": extras}], "findings": extras})

    assessment = bundle.get("assessment") or {}
    report = {
        "report": {
            "tool": APP_NAME,
            "version": VERSION,
            "format": "json",
            "schema": "ghosttrace.report.v1",
            "generated_at": generated_at or utc_now_iso(),
            "is_sample": bool(inv.get("is_sample")),
            "sample_notice": SAMPLE_NOTICE if inv.get("is_sample") else None,
            "disclaimer": DISCLAIMER,
            "risk_score": None,
            "risk_score_note": "GhostTrace does not produce an aggregate risk percentage or security verdict.",
        },
        "investigation": {
            "id": inv["id"],
            "type": inv["type"],
            "type_label": TYPE_LABELS.get(inv["type"], inv["type"]),
            "target": inv["target"],
            "status": inv["status"],
            "is_sample": bool(inv.get("is_sample")),
            "created_at": inv.get("created_at"),
            "started_at": inv.get("started_at"),
            "completed_at": inv.get("completed_at"),
            "duration_ms": inv.get("duration_ms"),
            "error": inv.get("error"),
            "progress": inv.get("progress"),
        },
        "summary": {
            "text": build_summary(bundle),
            "status_counts": assessment.get("status_counts") or {},
            "footprint": assessment.get("footprint") or {},
        },
        "assessment": {
            "evidence_confidence": assessment.get("evidence_confidence"),
            "information_completeness": assessment.get("information_completeness"),
            "exposure": assessment.get("exposure"),
            "methodology": assessment.get("methodology"),
        },
        "exposure_indicators": (assessment.get("exposure") or {}).get("indicators") or [],
        "entities": bundle.get("entities") or [],
        "relationships": bundle.get("relationships") or [],
        "sections": sections,
        "findings": findings,
        "sources": bundle.get("sources") or [],
        "correlation_notes": bundle.get("correlation_notes") or [],
        "limitations": bundle.get("limitations") or [],
    }
    return report


def json_report_bytes(bundle: dict[str, Any]) -> bytes:
    report = build_json_report(bundle)
    return json.dumps(report, indent=2, ensure_ascii=False, default=str).encode("utf-8")


# ============================================================================
# PDF report
# ============================================================================
def _pdf():
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.lib.enums import TA_LEFT

    navy = colors.HexColor("#0b1220")
    panel = colors.HexColor("#111c33")
    ink = colors.HexColor("#1e293b")
    muted = colors.HexColor("#5b6b82")
    cyan = colors.HexColor("#0e7490")
    violet = colors.HexColor("#6d28d9")
    line = colors.HexColor("#d5dde8")
    light = colors.HexColor("#f3f6fa")
    green = colors.HexColor("#047857")
    amber = colors.HexColor("#b45309")
    red = colors.HexColor("#b91c1c")
    slate = colors.HexColor("#475569")

    base = getSampleStyleSheet()
    styles = {
        "body": ParagraphStyle("gt_body", parent=base["BodyText"], fontName="Helvetica", fontSize=9, leading=13, textColor=ink, spaceAfter=4, alignment=TA_LEFT),
        "small": ParagraphStyle("gt_small", parent=base["BodyText"], fontName="Helvetica", fontSize=7.6, leading=10.4, textColor=ink, spaceAfter=0),
        "tiny": ParagraphStyle("gt_tiny", parent=base["BodyText"], fontName="Helvetica", fontSize=6.8, leading=9, textColor=muted, spaceAfter=0),
        "muted": ParagraphStyle("gt_muted", parent=base["BodyText"], fontName="Helvetica", fontSize=8, leading=11, textColor=muted, spaceAfter=2),
        "h1": ParagraphStyle("gt_h1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=navy, spaceBefore=8, spaceAfter=6),
        "h2": ParagraphStyle("gt_h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=navy, spaceBefore=8, spaceAfter=3),
        "h3": ParagraphStyle("gt_h3", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=8.8, leading=12, textColor=cyan, spaceBefore=6, spaceAfter=2),
        "cover_title": ParagraphStyle("gt_cover_title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=colors.white, alignment=TA_LEFT, spaceAfter=2),
        "cover_sub": ParagraphStyle("gt_cover_sub", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#a5f3fc"), alignment=TA_LEFT, spaceAfter=0),
        "cover_target": ParagraphStyle("gt_cover_target", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=colors.white, alignment=TA_LEFT, spaceAfter=0),
        "cover_meta": ParagraphStyle("gt_cover_meta", parent=base["BodyText"], fontName="Helvetica", fontSize=8, leading=11, textColor=colors.HexColor("#cbd5e1"), alignment=TA_LEFT, spaceAfter=0),
        "cell": ParagraphStyle("gt_cell", parent=base["BodyText"], fontName="Helvetica", fontSize=7.8, leading=10.2, textColor=ink, spaceAfter=0),
        "cell_bold": ParagraphStyle("gt_cell_bold", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=7.8, leading=10.2, textColor=ink, spaceAfter=0),
        "cell_head": ParagraphStyle("gt_cell_head", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=7.2, leading=9.4, textColor=colors.white, spaceAfter=0),
        "finding_title": ParagraphStyle("gt_ftitle", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=9.2, leading=12.5, textColor=navy, spaceAfter=1),
        "evidence": ParagraphStyle("gt_evidence", parent=base["BodyText"], fontName="Courier", fontSize=7.0, leading=9.6, textColor=colors.HexColor("#334155"), spaceAfter=0),
    }
    status_colors = {
        FindingStatus.CONFIRMED: green,
        FindingStatus.UNAVAILABLE: slate,
        FindingStatus.INCONCLUSIVE: amber,
        FindingStatus.ERROR: red,
        FindingStatus.NOT_CONFIGURED: violet,
        FindingStatus.INFORMATIONAL: cyan,
    }
    severity_colors = {"high": red, "medium": amber, "low": cyan, "info": slate}
    return {
        "A4": A4, "mm": mm, "colors": colors, "navy": navy, "panel": panel, "ink": ink, "muted": muted,
        "cyan": cyan, "violet": violet, "line": line, "light": light, "green": green, "amber": amber,
        "red": red, "slate": slate, "styles": styles, "status_colors": status_colors, "severity_colors": severity_colors,
    }


def _esc(text: Any) -> str:
    return _xml_escape(str(text if text is not None else ""))


def _soft_wrap(text: str) -> str:
    """Escape text and add zero-width break opportunities to long tokens."""
    escaped = _esc(text)
    for token in ("/", ".", "-", "_", "?", "&", "=", ":", "%"):
        escaped = escaped.replace(token, token + "\u200b")
    return escaped


def render_pdf_report(bundle: dict[str, Any]) -> bytes:
    """Render the intelligence report as PDF bytes using ReportLab Platypus."""
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas as pdf_canvas
    from reportlab.platypus import (
        BaseDocTemplate, Frame, KeepTogether, PageTemplate, Paragraph, Spacer, Table, TableStyle,
    )

    ctx = _pdf()
    styles = ctx["styles"]
    colors = ctx["colors"]
    ink, muted, navy, cyan, line, light = ctx["ink"], ctx["muted"], ctx["navy"], ctx["cyan"], ctx["line"], ctx["light"]

    report = build_json_report(bundle)
    inv = report["investigation"]
    assessment = report["assessment"]
    is_sample = bool(inv.get("is_sample"))

    buffer = io.BytesIO()
    margin_x = 18 * mm
    content_width = A4[0] - 2 * margin_x

    def P(text: Any, style: str = "body", *, soft: bool = False, color: Any = None) -> Paragraph:
        markup = _soft_wrap(text) if soft else _esc(text)
        if color is not None:
            markup = f'<font color="{color.hexval()}">{markup}</font>'
        return Paragraph(markup, styles[style])

    # ------------------------------------------------------------- page furniture
    def on_page(canv, doc):
        canv.saveState()
        canv.setFillColor(navy)
        canv.rect(0, A4[1] - 13 * mm, A4[0], 13 * mm, stroke=0, fill=1)
        canv.setFillColor(colors.white)
        canv.setFont("Helvetica-Bold", 8.5)
        canv.drawString(margin_x, A4[1] - 8.6 * mm, "GHOSTTRACE")
        canv.setFont("Helvetica", 7.2)
        canv.setFillColor(colors.HexColor("#a5f3fc"))
        canv.drawRightString(A4[0] - margin_x, A4[1] - 8.6 * mm, "DIGITAL FOOTPRINT INTELLIGENCE REPORT")
        canv.restoreState()

    class NumberedCanvas(pdf_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            pdf_canvas.Canvas.__init__(self, *args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._footer(total)
                pdf_canvas.Canvas.showPage(self)
            pdf_canvas.Canvas.save(self)

        def _footer(self, total):
            self.saveState()
            self.setStrokeColor(line)
            self.setLineWidth(0.6)
            self.line(margin_x, 13 * mm, A4[0] - margin_x, 13 * mm)
            self.setFont("Helvetica", 6.8)
            self.setFillColor(muted)
            self.drawString(margin_x, 9 * mm, "GhostTrace — public sources only — not a risk, security or guilt assessment")
            self.drawRightString(A4[0] - margin_x, 9 * mm, f"Page {self._pageNumber} of {total}")
            self.restoreState()

    doc = BaseDocTemplate(
        buffer, pagesize=A4, leftMargin=margin_x, rightMargin=margin_x, topMargin=19 * mm, bottomMargin=18 * mm,
        title=f"GhostTrace Intelligence Report — {inv['target']}", author="GhostTrace", subject="Digital Footprint Intelligence Report",
    )
    frame = Frame(margin_x, 18 * mm, content_width, A4[1] - 19 * mm - 18 * mm, id="body", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame], onPage=on_page)])

    story: list = []

    # ------------------------------------------------------------- cover block
    cover_rows = [
        [Paragraph("GHOSTTRACE · INTELLIGENCE REPORT", styles["cover_sub"])],
        [Paragraph("Digital Footprint<br/>Intelligence Report", styles["cover_title"])],
        [Spacer(1, 6)],
        [Paragraph(f"{_esc(inv['type_label'])}: {_esc(inv['target'])}", styles["cover_target"])],
        [Spacer(1, 4)],
        [Paragraph(
            f"Investigation {_esc(inv['id'])} &nbsp;·&nbsp; Generated {_esc(report['report']['generated_at'])} &nbsp;·&nbsp; "
            f"Data classification: {'SAMPLE DATA (synthetic)' if is_sample else 'Live collection from public sources'}",
            styles["cover_meta"],
        )],
    ]
    cover = Table(cover_rows, colWidths=[content_width - 16])
    cover.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), navy),
        ("LEFTPADDING", (0, 0), (-1, -1), 14),
        ("RIGHTPADDING", (0, 0), (-1, -1), 14),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ("TOPPADDING", (0, 0), (-1, 0), 14),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 14),
    ]))
    story.append(cover)
    if is_sample:
        story.append(Spacer(1, 6))
        banner = Table([[Paragraph("<b>SAMPLE DATA — NOT LIVE INTELLIGENCE.</b> " + _esc(SAMPLE_NOTICE), styles["cell_bold"])]], colWidths=[content_width])
        banner.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fee2e2")),
            ("BOX", (0, 0), (-1, -1), 0.8, ctx["red"]),
            ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(banner)

    # ------------------------------------------------------------- 1. summary
    story.append(Paragraph("1. Investigation summary", styles["h1"]))
    story.append(P(report["summary"]["text"], "body"))
    story.append(Spacer(1, 4))

    facts = [
        ["Investigation ID", inv["id"], "Status", inv["status"].capitalize()],
        ["Type", inv["type_label"], "Target", inv["target"]],
        ["Created", (inv.get("created_at") or "—").replace("T", " "), "Completed", (inv.get("completed_at") or "—").replace("T", " ")],
        ["Duration", f"{round((inv.get('duration_ms') or 0) / 1000, 1)} s" if inv.get("duration_ms") is not None else "—", "Data classification", "SAMPLE (synthetic)" if is_sample else "Live"],
    ]
    fact_rows = []
    for a, b, c, d in facts:
        fact_rows.append([P(a, "muted"), P(b, "cell_bold", soft=True), P(c, "muted"), P(d, "cell_bold", soft=True)])
    fact_table = Table(fact_rows, colWidths=[content_width * 0.16, content_width * 0.34, content_width * 0.17, content_width * 0.33])
    fact_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), light),
        ("BOX", (0, 0), (-1, -1), 0.6, line),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(fact_table)

    # ------------------------------------------------------------- 2. assessment
    story.append(Paragraph("2. Assessment", styles["h1"]))
    evidence = assessment.get("evidence_confidence") or {}
    completeness = assessment.get("information_completeness") or {}
    exposure = assessment.get("exposure") or {}
    counts_sev = exposure.get("counts") or {}
    footprint = report["summary"].get("footprint") or {}
    metric_rows = [[P("Measure", "cell_head"), P("Result", "cell_head"), P("What it means", "cell_head")]]
    metric_rows.append([
        P("Evidence confidence", "cell_bold"),
        P(f"<b>{_esc(evidence.get('label', 'n/a'))}</b> · {_esc(evidence.get('score', 0))}/100", "cell"),
        P(evidence.get("explanation") or "", "cell"),
    ])
    metric_rows.append([
        P("Information completeness", "cell_bold"),
        P(f"<b>{_esc(completeness.get('label', 'n/a'))}</b> · {_esc(completeness.get('score', 0))}% ({_esc(completeness.get('collectors_completed', 0))} of {_esc(completeness.get('collectors_total', 0))} collectors)", "cell"),
        P(completeness.get("explanation") or "", "cell"),
    ])
    exposure_result = (
        f"<b>{_esc(exposure.get('total', 0))} indicator(s)</b> · {_esc(counts_sev.get('high', 0))} high, {_esc(counts_sev.get('medium', 0))} medium, "
        f"{_esc(counts_sev.get('low', 0))} low, {_esc(counts_sev.get('info', 0))} informational"
    )
    metric_rows.append([
        P("Potential exposure indicators", "cell_bold"),
        P(exposure_result, "cell"),
        P("Discrete, evidence-backed observations about public exposure or configuration. Not a risk percentage; no aggregate risk score is produced.", "cell"),
    ])
    metric_rows.append([
        P("Footprint & graph", "cell_bold"),
        P(f"{_esc(footprint.get('entities', 0))} entities · {_esc(footprint.get('relationships', 0))} relationships · {_esc(footprint.get('findings', 0))} findings", "cell"),
        P("Footprint size reflects public presence only and is never treated as maliciousness.", "cell"),
    ])
    metric_table = Table(metric_rows, colWidths=[content_width * 0.19, content_width * 0.30, content_width * 0.51], repeatRows=1)
    metric_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("BACKGROUND", (0, 1), (-1, -1), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light]),
        ("BOX", (0, 0), (-1, -1), 0.6, line),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(metric_table)
    story.append(Spacer(1, 3))
    story.append(P(assessment.get("methodology") or "", "muted"))

    # ------------------------------------------------------------- 3. exposure
    story.append(Paragraph("3. Potential exposure indicators", styles["h1"]))
    indicators = report.get("exposure_indicators") or []
    if not indicators:
        story.append(P(exposure.get("summary") or "No potential exposure indicators were observed in the collected public data.", "body"))
    else:
        story.append(P(exposure.get("summary") or "", "muted"))
        for item in indicators:
            sev = item.get("severity", "info")
            sev_color = ctx["severity_colors"].get(sev, ctx["slate"])
            head = Paragraph(
                f'<font color="{sev_color.hexval()}"><b>[{_esc(item.get("severity_label", sev).upper())}]</b></font> '
                f'<b>{_esc(item.get("title", ""))}</b>',
                styles["finding_title"],
            )
            rows = [[head], [P(item.get("description", ""), "small")]]
            if item.get("evidence_source"):
                rows.append([P("Evidence source: " + str(item.get("evidence_source")), "tiny")])
            t = Table(rows, colWidths=[content_width])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fafbfd")),
                ("LINEBEFORE", (0, 0), (0, -1), 2.2, sev_color),
                ("BOX", (0, 0), (-1, -1), 0.4, line),
                ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            story.append(t)
            story.append(Spacer(1, 4))

    # ------------------------------------------------------------- 4. findings
    story.append(Paragraph("4. Findings", styles["h1"]))
    story.append(P(
        "Confirmed findings are observations directly supported by the evidence shown. 'Unavailable / not found' means the source was checked and the item was absent. "
        "'Inconclusive / not collected' items are information gaps and must not be read as negative findings. Every finding lists its source, collected timestamp, confidence and explanation.",
        "muted",
    ))
    if not report["sections"]:
        story.append(P("No findings were recorded for this investigation.", "body"))
    finding_index = 0
    for section in report["sections"]:
        story.append(Paragraph(_esc(section["title"]), styles["h2"]))
        for group in section["groups"]:
            items = group["findings"]
            if not items:
                continue
            story.append(Paragraph(f"{_esc(group['title'])} ({len(items)})", styles["h3"]))
            for f in items:
                finding_index += 1
                status = f.get("status", "")
                status_color = ctx["status_colors"].get(status, ctx["slate"])
                conf = f.get("confidence")
                conf_text = f"{f.get('confidence_label', 'n/a')}" + (f" ({conf}/100)" if conf is not None else "")
                title = Paragraph(
                    f'<font color="{status_color.hexval()}"><b>[{_esc(f.get("status_label", "").upper())}]</b></font> '
                    f'<b>{_esc(f.get("title", ""))}</b>',
                    styles["finding_title"],
                )
                meta = (
                    f"<b>Confidence:</b> {_esc(conf_text)} &nbsp;·&nbsp; <b>Source:</b> {_esc(f.get('source', ''))} &nbsp;·&nbsp; "
                    f"<b>Collected:</b> {_esc(str(f.get('collected_at', '')).replace('T', ' '))}"
                )
                rows = [[title], [Paragraph(meta, styles["tiny"])], [P(f.get("explanation", ""), "small")]]
                if f.get("evidence"):
                    ev = Table([[Paragraph(_soft_wrap(str(f["evidence"])), styles["evidence"])]], colWidths=[content_width - 20])
                    ev.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, -1), light),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]))
                    rows.append([ev])
                if f.get("source_url"):
                    rows.append([Paragraph("Source URL: " + _soft_wrap(str(f["source_url"])), styles["tiny"])])
                t = Table(rows, colWidths=[content_width])
                t.setStyle(TableStyle([
                    ("LINEBEFORE", (0, 0), (0, -1), 2.2, status_color),
                    ("BOX", (0, 0), (-1, -1), 0.4, line),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]))
                story.append(KeepTogether([t, Spacer(1, 5)]))

    # ------------------------------------------------------------- 5. relationships
    story.append(Paragraph("5. Relationships (intelligence graph)", styles["h1"]))
    relationships = report.get("relationships") or []
    if not relationships:
        story.append(P("No relationships were derived for this investigation.", "body"))
    else:
        entity_by_id = {e["id"]: e for e in report.get("entities") or []}
        rows = [[P("Source", "cell_head"), P("Relationship", "cell_head"), P("Target", "cell_head"), P("Conf.", "cell_head"), P("Basis & explanation", "cell_head")]]
        for rel in relationships:
            src = entity_by_id.get(rel["source_id"], {})
            dst = entity_by_id.get(rel["target_id"], {})
            basis = "Inferred" if rel.get("inferred") else "Direct"
            conf = f"{rel.get('confidence'):g}" if isinstance(rel.get("confidence"), (int, float)) else "—"
            rows.append([
                P(f"{src.get('label', '?')} [{src.get('type', '')}]", "cell", soft=True),
                P(rel.get("label") or rel.get("relation", ""), "cell_bold", soft=True),
                P(f"{dst.get('label', '?')} [{dst.get('type', '')}]", "cell", soft=True),
                P(conf, "cell"),
                Paragraph(f"<b>{basis}.</b> {_soft_wrap(rel.get('explanation', ''))}", styles["tiny"]),
            ])
        rel_table = Table(rows, colWidths=[content_width * 0.21, content_width * 0.15, content_width * 0.21, content_width * 0.06, content_width * 0.37], repeatRows=1)
        rel_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light]),
            ("BOX", (0, 0), (-1, -1), 0.6, line),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(rel_table)

    # ------------------------------------------------------------- 6. sources
    story.append(Paragraph("6. Sources & timestamps", styles["h1"]))
    sources = report.get("sources") or []
    if not sources:
        story.append(P("No sources recorded.", "body"))
    else:
        rows = [[P("Source", "cell_head"), P("Findings", "cell_head"), P("Latest collection", "cell_head"), P("Reference", "cell_head")]]
        for src in sources:
            rows.append([
                P(src.get("name", ""), "cell", soft=True),
                P(str(src.get("finding_count", "")), "cell"),
                P(str(src.get("last_collected_at", "")).replace("T", " "), "cell"),
                Paragraph(_soft_wrap(src.get("url") or "—"), styles["tiny"]),
            ])
        src_table = Table(rows, colWidths=[content_width * 0.36, content_width * 0.08, content_width * 0.18, content_width * 0.38], repeatRows=1)
        src_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light]),
            ("BOX", (0, 0), (-1, -1), 0.6, line),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(src_table)

    # ------------------------------------------------------------- 7. notes + limitations
    notes = report.get("correlation_notes") or []
    if notes:
        story.append(Paragraph("7. Correlation notes", styles["h1"]))
        for note in notes:
            story.append(Paragraph(f"• {_esc(note)}", ParagraphStyle("gt_bullet", parent=styles["body"], leftIndent=8, firstLineIndent=-8, spaceAfter=2)))

    story.append(Paragraph("8. Investigation limitations", styles["h1"]))
    for item in report.get("limitations") or []:
        story.append(Paragraph(f"• {_esc(item)}", ParagraphStyle("gt_bullet2", parent=styles["body"], leftIndent=8, firstLineIndent=-8, spaceAfter=2)))

    # ------------------------------------------------------------- disclaimer
    story.append(Spacer(1, 8))
    disc = Table([[Paragraph("<b>Disclaimer.</b> " + _esc(DISCLAIMER), styles["tiny"])]], colWidths=[content_width])
    disc.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), light),
        ("BOX", (0, 0), (-1, -1), 0.5, line),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(disc)

    doc.build(story, canvasmaker=NumberedCanvas)
    pdf = buffer.getvalue()
    buffer.close()
    return pdf
