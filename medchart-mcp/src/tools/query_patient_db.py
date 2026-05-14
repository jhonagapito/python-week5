"""
Tool implementation: query_patient_db.

Critical design choices:
  - Tool accepts a Literal query_type, NOT raw SQL. Pydantic rejects unknown
    types at the schema layer.
  - Each query_type maps to a hand-written, parameterized SQL statement.
    Caller-supplied params are bound with `?` placeholders — never
    string-formatted.
  - Row-level security: every statement is automatically filtered by the
    caller's department (or assigned_doctor for list_my_patients).
  - Column-level security: the returned rows are passed through
    policy.column_allowlist() so low-privilege roles never see hidden cols.
  - Result cap at 50 rows; truncated flag + warning surfaced to caller.
  - Rate limit per user is enforced before the query runs.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from ..db import DB_PATH, connect
from ..models import QueryPatientDBInput, QueryPatientDBOutput
from ..security import policy
from ..security.audit import audit
from ..security.auth import User
from ..security.rate_limiter import QUERY_LIMITER, RateLimitExceeded

ROW_CAP = 50
ALL_COLUMNS = [
    "id", "name", "dob", "assigned_doctor", "department",
    "diagnosis", "ssn", "insurance_id", "internal_notes",
]


class ToolDenied(Exception):
    """Raised when a tool refuses to act."""


async def query_patient_db_impl(
    input: QueryPatientDBInput,
    user: User,
    ctx: Any = None,
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    """Implementation of the query_patient_db MCP tool."""
    # Rate limit FIRST so denied calls also count toward the quota.
    try:
        QUERY_LIMITER.check(user.id)
    except RateLimitExceeded as e:
        audit({
            "actor": user.id, "tool": "query_patient_db", "action": "query",
            "decision": "denied", "reason": "rate_limited",
            "query_type": input.query_type,
        })
        if ctx is not None:
            await ctx.error(str(e))
        raise ToolDenied(f"Rate limit exceeded: {e}") from e

    allowed_columns = policy.column_allowlist(user, ALL_COLUMNS)

    # Build a stable SELECT list from the column allowlist. This is safe to
    # interpolate because allowed_columns is derived from a server-side
    # constant ALL_COLUMNS, never from user input.
    select_clause = ", ".join(allowed_columns)

    rows: list[dict[str, Any]] = []

    if input.query_type == "get_patient":
        patient_id = input.params.get("patient_id")
        if not isinstance(patient_id, str):
            audit({
                "actor": user.id, "tool": "query_patient_db", "action": "query",
                "decision": "denied", "reason": "missing_param",
                "query_type": "get_patient",
            })
            raise ToolDenied("Missing required param: patient_id")
        sql = (
            f"SELECT {select_clause} FROM patients "
            "WHERE id = ? AND department = ? LIMIT ?"
        )
        params: tuple[Any, ...] = (patient_id, user.department, ROW_CAP + 1)

    elif input.query_type == "list_my_patients":
        sql = (
            f"SELECT {select_clause} FROM patients "
            "WHERE assigned_doctor = ? AND department = ? LIMIT ?"
        )
        params = (user.id, user.department, ROW_CAP + 1)

    elif input.query_type == "search_diagnosis":
        keyword = input.params.get("diagnosis_keyword")
        if not isinstance(keyword, str):
            audit({
                "actor": user.id, "tool": "query_patient_db", "action": "query",
                "decision": "denied", "reason": "missing_param",
                "query_type": "search_diagnosis",
            })
            raise ToolDenied("Missing required param: diagnosis_keyword")
        # Bind the keyword as a parameter. Even if the attacker supplies
        # "' OR 1=1 --", SQLite treats it as a literal string for LIKE.
        sql = (
            f"SELECT {select_clause} FROM patients "
            "WHERE department = ? AND diagnosis LIKE ? LIMIT ?"
        )
        params = (user.department, f"%{keyword}%", ROW_CAP + 1)

    else:
        # Unreachable: Pydantic Literal already rejected this. Belt + braces.
        raise ToolDenied(f"Unknown query_type: {input.query_type}")

    try:
        with connect(db_path) as conn:
            fetched = conn.execute(sql, params).fetchall()
    except sqlite3.Error as e:
        audit({
            "actor": user.id, "tool": "query_patient_db", "action": "query",
            "decision": "denied", "reason": "db_error",
            "query_type": input.query_type, "error": str(e),
        })
        raise ToolDenied("Database error.") from e

    truncated = len(fetched) > ROW_CAP
    fetched = fetched[:ROW_CAP]
    rows = [{col: row[col] for col in allowed_columns} for row in fetched]

    output = QueryPatientDBOutput(
        rows=rows,
        row_count=len(rows),
        truncated=truncated,
        warning=(
            f"Result truncated to {ROW_CAP} rows." if truncated else None
        ),
    )

    audit({
        "actor": user.id, "tool": "query_patient_db", "action": "query",
        "decision": "allowed", "reason": "ok",
        "query_type": input.query_type,
        "params": input.params,
        "row_count": output.row_count,
        "truncated": truncated,
        "columns_returned": allowed_columns,
    })

    if ctx is not None:
        await ctx.info(
            f"query_patient_db({input.query_type}) -> {output.row_count} row(s)"
            + (" [truncated]" if truncated else "")
        )

    return output.model_dump()
