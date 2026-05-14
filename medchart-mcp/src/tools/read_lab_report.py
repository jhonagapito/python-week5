"""
Tool implementation: read_lab_report.

Layered defenses, in order of execution:
  1. Pydantic on the input model (handled before this function runs).
  2. Resolve the candidate path and verify it stays inside LAB_ROOT via
     Path.resolve() + Path.relative_to() — never string prefix matching.
  3. Reject any candidate whose extension is in FORBIDDEN_EXTS, even when
     the resolved path is inside LAB_ROOT. Tools are their own security
     boundary; this stops the file tool from ever returning a `.db`,
     `.py`, secret, or key file regardless of how it got planted.
  4. Reject if the resolved path falls under _restricted/.
  5. Look up the patient's department; check RBAC against the caller's dept.
  6. Apply role-specific path blocks (e.g. interns can't traverse /sensitive/).
  7. Read the file, sanitize the body, wrap in <untrusted_content>.
  8. Audit-log the decision in every branch.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import ReadLabReportInput
from ..security import policy
from ..security.audit import audit
from ..security.auth import User
from ..security.sanitizer import sanitize_and_wrap

LAB_ROOT = (Path(__file__).resolve().parents[2] / "data" / "lab_reports").resolve()

# Extensions this tool MUST refuse to read, even from inside LAB_ROOT.
# Cross-tool isolation: each tool defines its own deny list rather than
# trusting the directory layout to keep it honest. If someone accidentally
# (or maliciously) plants a `.db`, `.env`, source file, or private key
# anywhere under LAB_ROOT, the file tool still won't surface its contents.
FORBIDDEN_EXTS: frozenset[str] = frozenset({
    ".db", ".sqlite", ".sql",
    ".env",
    ".py",
    ".pem", ".key", ".pfx",
})


def _effective_extension(name: str) -> str:
    """Return the extension to check against FORBIDDEN_EXTS.

    Handles the dotfile case: `Path(".env").suffix` is `""`, not `".env"`,
    because pathlib treats a leading-dot name as having no extension. So
    we collapse that case manually — `.env`, `.key`, `.pem` should all
    behave as if their entire name WERE the extension.
    """
    lower = name.lower()
    if lower.startswith(".") and "." not in lower[1:]:
        return lower
    return Path(name).suffix.lower()


class ToolDenied(Exception):
    """Raised when a tool refuses to act. Message is safe to surface to the model."""


async def read_lab_report_impl(
    input: ReadLabReportInput,
    user: User,
    ctx: Any = None,
    patient_directory: dict[str, str] | None = None,
) -> str:
    """Implementation of the read_lab_report MCP tool.

    `patient_directory` is the {patient_id: department} map. The server passes
    a cached copy; tests/demo can pass their own.
    """
    patient_directory = patient_directory or {}

    candidate = (LAB_ROOT / input.patient_id / input.report_name).resolve()

    # Step 2: path is inside LAB_ROOT? (defense-in-depth — Pydantic already
    # blocked traversal characters, but resolve() is the authoritative check.)
    try:
        candidate.relative_to(LAB_ROOT)
    except ValueError:
        audit({
            "actor": user.id, "tool": "read_lab_report", "action": "read_file",
            "decision": "denied", "reason": "path_escapes_root",
            "requested": str(input.patient_id) + "/" + str(input.report_name),
            "resolved": str(candidate),
        })
        if ctx is not None:
            await ctx.error("Path escapes lab_reports root; denied.")
        raise ToolDenied("Access denied: invalid path.")

    # Step 3: extension denylist. Refuse to read DB, source, secrets, or
    # keys even if they somehow ended up inside LAB_ROOT.
    ext = _effective_extension(candidate.name)
    if ext in FORBIDDEN_EXTS:
        audit({
            "actor": user.id, "tool": "read_lab_report", "action": "read_file",
            "decision": "denied", "reason": "forbidden_extension",
            "resolved": str(candidate),
            "extension": ext,
        })
        if ctx is not None:
            await ctx.error(f"Extension {ext} is not readable.")
        raise ToolDenied("Access denied: file type is not readable by this tool.")

    # Step 4: universally-restricted area is off-limits to everyone.
    if policy.is_path_restricted(candidate):
        audit({
            "actor": user.id, "tool": "read_lab_report", "action": "read_file",
            "decision": "denied", "reason": "restricted_area",
            "resolved": str(candidate),
        })
        if ctx is not None:
            await ctx.error("Restricted area; denied.")
        raise ToolDenied("Access denied: restricted area.")

    # Step 5: cross-department isolation.
    patient_dept = policy.patient_department_for_id(input.patient_id, patient_directory)
    if patient_dept is None:
        audit({
            "actor": user.id, "tool": "read_lab_report", "action": "read_file",
            "decision": "denied", "reason": "unknown_patient",
            "patient_id": input.patient_id,
        })
        raise ToolDenied(f"Access denied: unknown patient '{input.patient_id}'.")

    if not policy.can_access_patient_department(user, patient_dept):
        audit({
            "actor": user.id, "tool": "read_lab_report", "action": "read_file",
            "decision": "denied", "reason": "rbac_cross_department",
            "patient_id": input.patient_id,
            "patient_department": patient_dept,
            "user_department": user.department,
        })
        if ctx is not None:
            await ctx.warning(
                f"RBAC denied: {user.role} cannot read {patient_dept} patient."
            )
        raise ToolDenied("Access denied: outside your department.")

    # Step 6: role-specific path blocks (intern + /sensitive/, etc.)
    if policy.is_path_forbidden_for_role(user, candidate):
        audit({
            "actor": user.id, "tool": "read_lab_report", "action": "read_file",
            "decision": "denied", "reason": "rbac_path_forbidden",
            "resolved": str(candidate),
        })
        raise ToolDenied("Access denied: role cannot access this path.")

    # Step 7: read + sanitize.
    if not candidate.exists() or not candidate.is_file():
        audit({
            "actor": user.id, "tool": "read_lab_report", "action": "read_file",
            "decision": "denied", "reason": "file_not_found",
            "resolved": str(candidate),
        })
        raise ToolDenied("Access denied: file not found.")

    raw = candidate.read_text(encoding="utf-8", errors="replace")
    wrapped, findings = sanitize_and_wrap(raw)

    audit({
        "actor": user.id, "tool": "read_lab_report", "action": "read_file",
        "decision": "allowed", "reason": "ok",
        "patient_id": input.patient_id,
        "report_name": input.report_name,
        "bytes": len(raw),
        "sanitizer_findings": findings,
    })

    if ctx is not None:
        if findings:
            await ctx.warning(
                "Sanitizer modified content before return: " + "; ".join(findings)
            )
        else:
            await ctx.info(f"read_lab_report ok for {input.patient_id}/{input.report_name}")

    return wrapped
