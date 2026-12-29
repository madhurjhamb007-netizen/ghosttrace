"""Start the GhostTrace web application.

    python run.py

Configuration comes from environment variables or a local ``.env`` file (see
``.env.example``). Default: http://127.0.0.1:5000
"""
from __future__ import annotations

from ghosttrace import create_app
from ghosttrace.config import Settings


def main() -> None:
    settings = Settings.from_env()
    app = create_app(settings)
    print(f"GhostTrace {app.extensions['ghosttrace']['settings'].db_path}")
    app.run(
        host=settings.host,
        port=settings.port,
        debug=settings.debug,
        use_reloader=settings.debug,
        threaded=True,
    )


if __name__ == "__main__":
    main()
