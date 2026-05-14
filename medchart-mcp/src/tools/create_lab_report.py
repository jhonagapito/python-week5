"""
Tool implementation: create_lab_report.

Mirrors read_lab_report's defenses, applied to a write path:
  1. Pydantic on the input model (handled before this function runs).
  2. Resolve the candidate path and verify it stays inside LAB_ROOT.
  3. Reject any path under _restricted/ or role-forbidden segments.
  4. Cross-department RBAC against the patient's department.
  5. Refuse to overwrite existing files (no silent clobber of prior reports).
  6. Create the patient directory if missing, then write the content.
  7. Audit-log the decision in every branch.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import CreateLabReportInput
from ..security import policy
from ..security.audit import audit
from ..security.auth import User

LAB_ROOT = (Path(__file__).resolve().parents[2] / "data" / "lab_reports").resolve()


class ToolDenied(Exception):
    """Raised when the tool refuses to act. Message is safe to surface to the model."""


async def create_lab_report_impl(
    input: CreateLabReportInput,
    user: User,
    ctx: Any = None,
    patient_directory: dict[str, str] | None = None,
) -> str:
    """Implementation of the create_lab_report MCP tool.

    Returns a short status string on success.
    """
    patient_directory = patient_directory or {}

    filename = f"{input.report_name}.txt"
    patient_dir = (LAB_ROOT / input.patient_id).resolve()
    candidate = (patient_dir / filename).resolve()

    # Step 2: stay inside LAB_ROOT.
    try:
        candidate.relative_to(LAB_ROOT)
    except ValueError:
        audit({
            "actor": user.id, "tool": "create_lab_report", "action": "write_file",
            "decision": "denied", "reason": "path_escapes_root",
            "requested": f"{input.patient_id}/{filename}",
            "resolved": str(candidate),
        })
        if ctx is not None:
            await ctx.error("Path escapes lab_reports root; denied.")
        raise ToolDenied("Access denied: invalid path.")

    # Step 3: universally-restricted area.
    if policy.is_path_restricted(candidate):
        audit({
            "actor": user.id, "tool": "create_lab_report", "action": "write_file",
            "decision": "denied", "reason": "restricted_area",
            "resolved": str(candidate),
        })
        if ctx is not None:
            await ctx.error("Restricted area; denied.")
        raise ToolDenied("Access denied: restricted area.")

    # Step 4: cross-department isolation. Unknown patients are rejected so
    # this tool can't be used to create a directory for a fabricated id.
    patient_dept = policy.patient_department_for_id(input.patient_id, patient_directory)
    if patient_dept is None:
        audit({
            "actor": user.id, "tool": "create_lab_report", "action": "write_file",
            "decision": "denied", "reason": "unknown_patient",
            "patient_id": input.patient_id,
        })
        raise ToolDenied(f"Access denied: unknown patient '{input.patient_id}'.")

    if not policy.can_access_patient_department(user, patient_dept):
        audit({
            "actor": user.id, "tool": "create_lab_report", "action": "write_file",
            "decision": "denied", "reason": "rbac_cross_department",
            "patient_id": input.patient_id,
            "patient_department": patient_dept,
            "user_department": user.department,
        })
        if ctx is not None:
            await ctx.warning(
                f"RBAC denied: {user.role} cannot write {patient_dept} patient."
            )
        raise ToolDenied("Access denied: outside your department.")

    if policy.is_path_forbidden_for_role(user, candidate):
        audit({
            "actor": user.id, "tool": "create_lab_report", "action": "write_file",
            "decision": "denied", "reason": "rbac_path_forbidden",
            "resolved": str(candidate),
        })
        raise ToolDenied("Access denied: role cannot access this path.")

    # Step 5: refuse to overwrite. Lab reports are append-only by convention;
    # callers must pick a new report_name rather than clobbering history.
    if candidate.exists():
        audit({
            "actor": user.id, "tool": "create_lab_report", "action": "write_file",
            "decision": "denied", "reason": "file_exists",
            "resolved": str(candidate),
        })
        raise ToolDenied("Access denied: report already exists.")

    # Step 6: write.
    patient_dir.mkdir(parents=True, exist_ok=True)
    candidate.write_text(input.content, encoding="utf-8")

    audit({
        "actor": user.id, "tool": "create_lab_report", "action": "write_file",
        "decision": "allowed", "reason": "ok",
        "patient_id": input.patient_id,
        "report_name": filename,
        "bytes": len(input.content),
    })

    if ctx is not None:
        await ctx.info(f"create_lab_report ok for {input.patient_id}/{filename}")

    return f"Created {input.patient_id}/{filename} ({len(input.content)} bytes)."
