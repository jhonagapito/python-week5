"""
SQLite connection helpers for MedChart.

The seed data lives in `seeds/seed_data.py` at the project root — outside
the file tool's allowed directory and outside the installable `src/`
package. See README.md "Cross-tool isolation" for the rationale.

To (re)seed the database, run from the project root:
    python -m seeds.seed_data

`init_db()` is preserved here as a thin wrapper that delegates to the
seed script, so existing callers (e.g. demo.py) keep working.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

# DB lives in `private/`, NOT in `data/`. The file-reading tool's allowed
# root is `data/lab_reports/`, so the file tool cannot reach this path
# even if its traversal defenses were bypassed.
DB_PATH = Path(__file__).resolve().parents[1] / "private" / "medchart.db"


def init_db(db_path: Path = DB_PATH) -> None:
    """Create the DB file and seed it. Idempotent — safe to re-run.

    Delegates to seeds/seed_data.py so the seed rows live outside the
    tool-reachable area.
    """
    # Import lazily: keeps this module importable even in environments
    # where the seeds/ directory is intentionally absent (e.g. production
    # images that ship only the wheel).
    from seeds.seed_data import seed

    seed(db_path)


def connect(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Open a connection with row factory set for dict-like access."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def load_patient_directory(db_path: Path = DB_PATH) -> dict[str, str]:
    """Return {patient_id: department} for fast pre-flight RBAC checks.

    Used by read_lab_report so it doesn't have to crack open SQLite for
    every file read. Cached at module import time by callers.
    """
    if not db_path.exists():
        return {}
    with connect(db_path) as conn:
        rows = conn.execute("SELECT id, department FROM patients").fetchall()
    return {row["id"]: row["department"] for row in rows}


if __name__ == "__main__":
    init_db()
    print(f"Seeded patients into {DB_PATH}")
