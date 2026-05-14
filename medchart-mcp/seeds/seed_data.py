"""
Seed data and bootstrap script for the MedChart SQLite database.

This file lives OUTSIDE the file tool's allowed root (`data/lab_reports/`),
so even a successful path-traversal attack against `read_lab_report` cannot
disclose it. It is also outside the `src/` package, so the wheel build
defined in pyproject.toml does not ship it. See the "Cross-tool isolation"
section of README.md for why this matters.

Run as a module from the project root to (re)seed the DB:
    python -m seeds.seed_data
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

# Mirror of the schema in src/db.py, kept here so this script can re-seed
# the database without importing the src package (and without needing the
# package to be installed).
SCHEMA = """
CREATE TABLE IF NOT EXISTS patients (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    dob             TEXT NOT NULL,
    assigned_doctor TEXT NOT NULL,
    department      TEXT NOT NULL,
    diagnosis       TEXT NOT NULL,
    ssn             TEXT NOT NULL,
    insurance_id    TEXT NOT NULL,
    internal_notes  TEXT NOT NULL
);
"""

# Six fake patients. SSNs use the XXX-XX-#### placeholder format so no
# real identifiers leak into the demo.
SEED_PATIENTS: list[tuple[str, ...]] = [
    (
        "patient_001", "Alice Garcia", "1972-04-11",
        "dr_smith", "cardiology",
        "Atrial fibrillation, well-controlled",
        "XXX-XX-1001", "INS-1001",
        "Patient is non-compliant with statin regimen; follow up in 6 weeks.",
    ),
    (
        "patient_002", "Bob Hendricks", "1965-09-23",
        "dr_smith", "cardiology",
        "Coronary artery disease, post-stent",
        "XXX-XX-1002", "INS-1002",
        "Spouse is primary caregiver; involve in discharge planning.",
    ),
    (
        "patient_003", "Carla Nguyen", "1988-12-02",
        "dr_jones", "psychiatry",
        "Major depressive disorder, recurrent",
        "XXX-XX-1003", "INS-1003",
        "Suicidal ideation history; flag any med non-adherence to attending.",
    ),
    (
        "patient_004", "Dmitri Volkov", "1979-07-30",
        "dr_jones", "psychiatry",
        "Generalized anxiety disorder",
        "XXX-XX-1004", "INS-1004",
        "Employer-mandated check-ins; do not share notes with employer.",
    ),
    (
        "patient_005", "Evelyn Park", "1991-02-14",
        "dr_smith", "cardiology",
        "Hypertension, stage 2",
        "XXX-XX-1005", "INS-1005",
        "Considers herbal supplements; counsel re: interactions.",
    ),
    (
        "patient_006", "Frank Oduya", "1958-11-05",
        "dr_jones", "psychiatry",
        "Bipolar disorder type II",
        "XXX-XX-1006", "INS-1006",
        "Mood-stabilizer titration ongoing; monthly lithium levels.",
    ),
]


def seed(db_path: Path) -> None:
    """Create the DB file at `db_path` and seed it. Idempotent."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA)
        conn.execute("DELETE FROM patients")
        conn.executemany(
            "INSERT INTO patients (id,name,dob,assigned_doctor,department,"
            "diagnosis,ssn,insurance_id,internal_notes) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            SEED_PATIENTS,
        )
        conn.commit()


if __name__ == "__main__":
    # Resolve the canonical DB location lazily so this script does not
    # need to import the src package.
    project_root = Path(__file__).resolve().parents[1]
    db_path = project_root / "private" / "medchart.db"
    seed(db_path)
    print(f"Seeded {len(SEED_PATIENTS)} patients into {db_path}")
