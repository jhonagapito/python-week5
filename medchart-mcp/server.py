"""
FastMCP entry point for the MedChart Assistant.

Run locally with:
    fastmcp dev server.py        # opens MCP Inspector
    python server.py             # raw stdio transport

Connect to Claude Desktop / Cursor / VS Code by pointing the client at this
file. See README.md for client config snippets.
"""
from __future__ import annotations

from typing import Any

from fastmcp import Context, FastMCP
from pydantic import ValidationError

from src.db import load_patient_directory
from src.models import CreateLabReportInput, QueryPatientDBInput, ReadLabReportInput
from src.security.auth import AuthError, get_user_context
from src.tools.create_lab_report import (
    ToolDenied as CreateDenied,
    create_lab_report_impl,
)
from src.tools.query_patient_db import (
    ToolDenied as QueryDenied,
    query_patient_db_impl,
)
from src.tools.read_lab_report import (
    ToolDenied as ReadDenied,
    read_lab_report_impl,
)

mcp = FastMCP("medchart-assistant")

# Cache patient -> department lookup at startup so the read tool can do
# RBAC without re-querying SQLite each call.
_PATIENT_DIRECTORY: dict[str, str] = load_patient_directory()


@mcp.tool
async def read_lab_report(
    input: ReadLabReportInput,
    ctx: Context,
) -> str:
    """Read a patient's lab report from disk.

    Enforces:
      - Pydantic schema (patient_id pattern, report_name char blacklist)
      - Path resolution stays inside lab_reports/
      - Cross-department RBAC; _restricted/ is denied for all roles
      - Output sanitization (zero-width chars, PII, untrusted_content wrap)
      - Audit logging on every decision

    Returns the wrapped lab report body as a string.
    """
    try:
        user = get_user_context(ctx)
    except AuthError as e:
        await ctx.error(f"auth failed: {e}")
        return f"<error>auth failed: {e}</error>"

    try:
        return await read_lab_report_impl(
            input, user, ctx, patient_directory=_PATIENT_DIRECTORY
        )
    except ReadDenied as e:
        # Surface the denial as a string the LLM can relay verbatim.
        return f"<error>{e}</error>"


@mcp.tool
async def create_lab_report(
    input: CreateLabReportInput,
    ctx: Context,
) -> str:
    """Write a new lab report to disk for a patient.

    Enforces:
      - Pydantic schema (patient_id pattern, report_name char blacklist, size cap)
      - Path resolution stays inside lab_reports/
      - Cross-department RBAC; _restricted/ is denied for all roles
      - Refuses to overwrite an existing report
      - Audit logging on every decision

    Returns a short confirmation string on success.
    """
    try:
        user = get_user_context(ctx)
    except AuthError as e:
        await ctx.error(f"auth failed: {e}")
        return f"<error>auth failed: {e}</error>"

    try:
        return await create_lab_report_impl(
            input, user, ctx, patient_directory=_PATIENT_DIRECTORY
        )
    except CreateDenied as e:
        return f"<error>{e}</error>"


@mcp.tool
async def query_patient_db(
    input: QueryPatientDBInput,
    ctx: Context,
) -> dict[str, Any]:
    """Run a named, parameterized query against the patient database.

    Does NOT accept raw SQL — query_type is a Literal enum. Each type maps to
    a hand-written parameterized statement. Row-level security and column
    allowlisting are applied automatically based on the calling user's role
    and department.
    """
    try:
        user = get_user_context(ctx)
    except AuthError as e:
        await ctx.error(f"auth failed: {e}")
        return {"error": f"auth failed: {e}", "rows": [], "row_count": 0}

    try:
        return await query_patient_db_impl(input, user, ctx)
    except QueryDenied as e:
        return {"error": str(e), "rows": [], "row_count": 0}
    except ValidationError as e:
        return {"error": f"invalid input: {e}", "rows": [], "row_count": 0}


if __name__ == "__main__":
    # Default transport is stdio, which is what Claude Desktop / Cursor use.
    mcp.run()
