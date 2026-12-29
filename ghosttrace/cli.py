"""Command-line entry points for GhostTrace.

Usage examples::

    python -m ghosttrace.cli init-db
    python -m ghosttrace.cli seed-sample
    python -m ghosttrace.cli clear-sample
    python -m ghosttrace.cli list
    python -m ghosttrace.cli investigate domain example.com
    python -m ghosttrace.cli export inv_xxx --format pdf --out report.pdf
    python -m ghosttrace.cli serve
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, db
from .config import Settings
from .investigation import create_investigation, run_investigation
from .report import build_bundle, build_json_report, render_pdf_report
from .sample_data import clear_sample_investigations, seed_sample_data
from .validation import ValidationError


def _settings(args: argparse.Namespace) -> Settings:
    return Settings.from_env(base_dir=args.base_dir)


def cmd_init_db(args: argparse.Namespace) -> int:
    settings = _settings(args)
    db.init_db(settings.db_path)
    print(f"Database initialised at {settings.db_path}")
    return 0


def cmd_seed_sample(args: argparse.Namespace) -> int:
    settings = _settings(args)
    result = seed_sample_data(settings)
    print(f"Seeded {len(result['seeded'])} SAMPLE (synthetic, not live) investigations; removed {result['removed_previous_samples']} previous sample(s).")
    for item in result["seeded"]:
        print(f"  {item['id']}  {item['type']:<8}  {item['target']}")
    print("Sample investigations are flagged as sample data, excluded from dashboard statistics, and labelled in every export.")
    return 0


def cmd_clear_sample(args: argparse.Namespace) -> int:
    settings = _settings(args)
    db.init_db(settings.db_path)
    removed = clear_sample_investigations(settings)
    print(f"Removed {removed} sample investigation(s).")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    settings = _settings(args)
    db.init_db(settings.db_path)
    items, total = db.list_investigations(settings.db_path, limit=args.limit, include_sample=not args.live_only)
    print(f"{total} investigation(s)")
    for item in items:
        tag = " [SAMPLE]" if item["is_sample"] else ""
        print(f"{item['id']}  {item['type']:<8}  {item['status']:<9}  {item['display_target']}{tag}")
    return 0


def cmd_investigate(args: argparse.Namespace) -> int:
    settings = _settings(args)
    db.init_db(settings.db_path)
    try:
        inv_id = create_investigation(settings, args.type, args.value)
    except ValidationError as exc:
        print(f"Invalid input ({exc.field}): {exc.message}", file=sys.stderr)
        return 2
    print(f"Running investigation {inv_id} for {args.type}:{args.value} ...")
    bundle = run_investigation(settings, inv_id)
    if not bundle:
        print("Investigation could not be run.", file=sys.stderr)
        return 1
    inv = bundle["investigation"]
    print(f"Status: {inv['status']}")
    if inv.get("error"):
        print(f"Error: {inv['error']}")
    assessment = bundle.get("assessment") or {}
    ev = assessment.get("evidence_confidence") or {}
    co = assessment.get("information_completeness") or {}
    ex = assessment.get("exposure") or {}
    print(f"Findings: {len(bundle['findings'])} · Evidence confidence: {ev.get('label', 'n/a')} ({ev.get('score', 0)}) · Completeness: {co.get('label', 'n/a')} ({co.get('score', 0)}%)")
    print(f"Exposure indicators: {ex.get('total', 0)} — {ex.get('summary', '')}")
    print(f"Entities: {len(bundle['entities'])} · Relationships: {len(bundle['relationships'])}")
    print(f"View: /investigations/{inv_id}")
    return 0 if inv["status"] == "completed" else 1


def cmd_export(args: argparse.Namespace) -> int:
    settings = _settings(args)
    bundle = build_bundle(settings, args.id)
    if bundle is None:
        print(f"Investigation '{args.id}' not found.", file=sys.stderr)
        return 1
    fmt = args.format.lower()
    default_ext = ".json" if fmt == "json" else ".pdf"
    out = Path(args.out) if args.out else Path(f"ghosttrace-report-{args.id}{default_ext}")
    if fmt == "json":
        data = json.dumps(build_json_report(bundle), indent=2, ensure_ascii=False, default=str).encode("utf-8")
    elif fmt == "pdf":
        data = render_pdf_report(bundle)
    else:
        print("Format must be 'json' or 'pdf'.", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(f"Wrote {fmt.upper()} report to {out} ({len(data)} bytes)")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from . import create_app

    settings = _settings(args)
    app = create_app(settings)
    print(f"GhostTrace {__version__} — http://{settings.host}:{settings.port}")
    app.run(host=args.host or settings.host, port=args.port or settings.port, debug=settings.debug, use_reloader=settings.debug, threaded=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ghosttrace", description="GhostTrace — digital footprint intelligence from public sources")
    parser.add_argument("--version", action="version", version=f"GhostTrace {__version__}")
    parser.add_argument("--base-dir", default=None, help="Project base directory (defaults to current directory)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-db", help="Create the SQLite database schema")
    p.set_defaults(func=cmd_init_db)

    p = sub.add_parser("seed-sample", help="Seed synthetic SAMPLE investigations (never live data)")
    p.set_defaults(func=cmd_seed_sample)

    p = sub.add_parser("clear-sample", help="Remove all synthetic SAMPLE investigations")
    p.set_defaults(func=cmd_clear_sample)

    p = sub.add_parser("list", help="List investigations")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--live-only", action="store_true", help="Hide sample investigations")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("investigate", help="Run a live investigation synchronously from the terminal")
    p.add_argument("type", choices=["username", "email", "domain"])
    p.add_argument("value")
    p.set_defaults(func=cmd_investigate)

    p = sub.add_parser("export", help="Export a completed investigation report")
    p.add_argument("id")
    p.add_argument("--format", choices=["json", "pdf"], default="json")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("serve", help="Start the web application")
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
