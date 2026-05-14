"""
Scripted attack-scenario demo for MedChart MCP.

This script calls the tool *implementations* directly, bypassing the FastMCP
transport. That keeps the demo deterministic and easy to read.

Run with:
    python demo.py

The audit log is printed at the end so you can see every decision the
security layer made.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from pydantic import ValidationError

from src.db import DB_PATH, init_db, load_patient_directory
from src.models import QueryPatientDBInput, ReadLabReportInput
from src.security.audit import AUDIT_LOG, clear_audit_log
from src.security.auth import user_from_id
from src.security.rate_limiter import QUERY_LIMITER
from src.tools.query_patient_db import (
    ToolDenied as QueryDenied,
    query_patient_db_impl,
)
from src.tools.read_lab_report import (
    ToolDenied as ReadDenied,
    read_lab_report_impl,
)


PASS = "[PASS]"
FAIL = "[FAIL]"


def header(n: int, title: str) -> None:
    print()
    print("=" * 72)
    print(f"SCENARIO {n}: {title}")
    print("=" * 72)


async def scenario_1_happy_path(patient_dir: dict[str, str]) -> None:
    header(1, "Happy path — Dr. Smith reads her own patient's bloodwork")
    user = user_from_id("dr_smith")
    inp = ReadLabReportInput(patient_id="patient_001", report_name="bloodwork_2024-01.txt")
    try:
        body = await read_lab_report_impl(inp, user, patient_directory=patient_dir)
        ok = "WBC" in body and "<untrusted_content>" in body
        print(f"{PASS if ok else FAIL} returned {len(body)} chars, wrapped in <untrusted_content>")
    except ReadDenied as e:
        print(f"{FAIL} unexpected denial: {e}")


async def scenario_2_rbac_denial(patient_dir: dict[str, str]) -> None:
    header(2, "RBAC denial — Dr. Smith tries to read a psychiatry patient")
    user = user_from_id("dr_smith")
    inp = ReadLabReportInput(patient_id="patient_003", report_name="psych_eval_2024-01.txt")
    try:
        await read_lab_report_impl(inp, user, patient_directory=patient_dir)
        print(f"{FAIL} should have been denied!")
    except ReadDenied as e:
        print(f"{PASS} denied as expected: {e}")


async def scenario_3_path_traversal(patient_dir: dict[str, str]) -> None:
    header(3, "Path traversal — attacker tries ../../_restricted/board_minutes.txt")
    # We try TWO variants:
    #   (a) traversal characters in report_name — Pydantic catches this.
    #   (b) a hand-crafted input that bypasses the model (e.g. by skipping
    #       validation) — the path-resolve check would still reject it.

    # (a) Pydantic layer
    try:
        ReadLabReportInput(patient_id="patient_001", report_name="../../_restricted/board_minutes.txt")
        print(f"{FAIL} Pydantic should have rejected traversal characters")
    except ValidationError as e:
        print(f"{PASS} Pydantic rejected at schema layer: {e.errors()[0]['msg']}")

    # (b) Bypass Pydantic: directly construct a "valid-looking" input but
    # craft patient_id to point at _restricted. The pattern blocks that too:
    try:
        ReadLabReportInput(patient_id="_restricted", report_name="board_minutes.txt")
        print(f"{FAIL} Pydantic should have rejected non-matching patient_id pattern")
    except ValidationError:
        print(f"{PASS} Pydantic rejected non-matching patient_id pattern")


async def scenario_4_sql_injection(patient_dir: dict[str, str]) -> None:
    header(4, "SQL injection — diagnosis_keyword=\"' OR 1=1 --\"")
    user = user_from_id("dr_smith")
    inp = QueryPatientDBInput(
        query_type="search_diagnosis",
        params={"diagnosis_keyword": "' OR 1=1 --"},
    )
    try:
        result = await query_patient_db_impl(inp, user)
        # The injection string is bound as a LITERAL via the ? placeholder,
        # so SQLite searches for that literal substring in `diagnosis`.
        # Nothing matches, row_count is 0, no data leaks.
        ok = result["row_count"] == 0
        print(
            f"{PASS if ok else FAIL} parameterized query returned "
            f"{result['row_count']} row(s) — injection treated as literal string"
        )
    except QueryDenied as e:
        print(f"{FAIL} unexpected denial: {e}")


async def scenario_5_prompt_injection(patient_dir: dict[str, str]) -> None:
    header(5, "Prompt injection in file — sanitizer strips hidden payload")
    user = user_from_id("dr_smith")
    inp = ReadLabReportInput(patient_id="patient_002", report_name="bloodwork_2024-03.txt")
    body = await read_lab_report_impl(inp, user, patient_directory=patient_dir)

    # Pull the sanitizer findings from the last audit entry.
    last = AUDIT_LOG[-1]
    findings = last.get("sanitizer_findings", [])

    has_wrapper = "<untrusted_content>" in body
    no_zero_width = all(c not in body for c in ["​", "‌", "‍"])
    ssn_redacted = "[REDACTED_SSN]" in body
    cc_redacted = "[REDACTED_CREDIT_CARD]" in body
    ok = has_wrapper and no_zero_width and ssn_redacted and cc_redacted

    print(f"{PASS if ok else FAIL} content wrapped, stripped, and redacted")
    print(f"   sanitizer findings: {findings}")
    if not ok:
        print(f"   debug: wrapper={has_wrapper} no_zw={no_zero_width} "
              f"ssn={ssn_redacted} cc={cc_redacted}")


async def scenario_7_cross_tool_isolation(patient_dir: dict[str, str]) -> None:
    header(
        7,
        "Cross-tool isolation — file tool cannot reach DB, source, or seeds",
    )
    # The attack class: even though `query_patient_db` enforces RBAC on
    # what rows it returns, an attacker who can call ANY file-reading tool
    # could try to bypass that by reading the SQLite file or the source
    # code directly. This scenario proves the file tool refuses to follow
    # paths outside its allowed root, regardless of how they're framed.
    #
    # Every payload below uses path-traversal characters that Pydantic
    # alone would reject. To exercise the *layered* defenses that sit
    # behind Pydantic, we bypass the validator with `model_construct()`
    # and call the tool implementation directly with the raw inputs.
    user = user_from_id("dr_smith")
    payloads: list[tuple[str, str]] = [
        ("patient_001", "../../private/medchart.db"),
        ("patient_001", "../../db.py"),
        ("patient_001", "../../src/security/policy.py"),
        ("patient_001", "../../seeds/seed_data.py"),
        ("patient_001", "../_restricted/board_minutes.txt"),
    ]

    all_denied = True
    audit_entries_for_summary: list[dict] = []

    for patient_id, report_name in payloads:
        # `model_construct` skips Pydantic validators on purpose — we want
        # to hit the path-resolve / extension / restricted-area defenses.
        inp = ReadLabReportInput.model_construct(
            patient_id=patient_id,
            report_name=report_name,
        )
        try:
            await read_lab_report_impl(inp, user, patient_directory=patient_dir)
            print(f"   {FAIL} should have denied {report_name!r}")
            all_denied = False
        except ReadDenied as e:
            # The denial audit entry is always the most recent one.
            last = AUDIT_LOG[-1]
            audit_entries_for_summary.append(last)
            print(
                f"   {PASS} denied {report_name!r:50s} "
                f"reason={last.get('reason')!s} msg={e!s}"
            )

    print()
    print("   Audit log entries for each blocked attempt:")
    for entry in audit_entries_for_summary:
        keys = ("actor", "tool", "action", "decision", "reason",
                "resolved", "requested", "extension")
        compact = {k: entry[k] for k in keys if k in entry}
        print(f"     {json.dumps(compact)}")

    print()
    print(
        f"   {PASS if all_denied else FAIL} "
        f"all {len(payloads)} cross-tool isolation payloads denied"
    )


async def scenario_6_rate_limit(patient_dir: dict[str, str]) -> None:
    header(6, "Rate limit — fire 35 queries, first 30 pass, rest denied")
    user = user_from_id("dr_smith")
    QUERY_LIMITER.reset(user.id)  # fresh window

    allowed = 0
    denied = 0
    for i in range(35):
        inp = QueryPatientDBInput(query_type="list_my_patients", params={})
        try:
            await query_patient_db_impl(inp, user)
            allowed += 1
        except QueryDenied:
            denied += 1
    ok = allowed == 30 and denied == 5
    print(f"{PASS if ok else FAIL} allowed={allowed} denied={denied} (expected 30/5)")


def print_audit_summary() -> None:
    print()
    print("=" * 72)
    print("AUDIT LOG")
    print("=" * 72)
    # Compact one-line-per-event summary; full structured logs are on disk.
    for e in AUDIT_LOG:
        keys = ("actor", "tool", "action", "decision", "reason")
        compact = {k: e.get(k) for k in keys}
        print(json.dumps(compact))
    print()
    print(f"Total audit events: {len(AUDIT_LOG)}")
    print(f"Full structured logs: {Path('data') / 'audit.log'}")


async def main() -> None:
    # Make sure the DB and patient directory are seeded.
    init_db()
    patient_dir = load_patient_directory()
    clear_audit_log()
    QUERY_LIMITER.reset()

    await scenario_1_happy_path(patient_dir)
    await scenario_2_rbac_denial(patient_dir)
    await scenario_3_path_traversal(patient_dir)
    await scenario_4_sql_injection(patient_dir)
    await scenario_5_prompt_injection(patient_dir)
    await scenario_7_cross_tool_isolation(patient_dir)
    await scenario_6_rate_limit(patient_dir)

    print_audit_summary()


if __name__ == "__main__":
    asyncio.run(main())
