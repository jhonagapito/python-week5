"""
Role-based access control (RBAC) policy.

Centralizing every "is this allowed?" check here means policy can be audited
in one place and unit-tested without spinning up a FastMCP server.

Rules:
  - A doctor can access patients only in their own department.
  - Interns can read patient rows BUT cannot see `internal_notes`,
    `ssn`, or `insurance_id` columns. They also cannot read files under
    any `/sensitive/` subtree.
  - Nobody — regardless of role — may access `_restricted/`.
  - Cardiologists/psychiatrists see all sensitive columns for their own
    department's patients.

These rules are intentionally simple. A real deployment would express them
in something like OPA/Rego so security can change policy without redeploying.
"""
from __future__ import annotations

from pathlib import Path

from .auth import User

# Columns that are NEVER returned to anyone via query_patient_db.
# (e.g. internal audit columns, soft-delete flags.) Keep empty for the demo.
GLOBALLY_HIDDEN_COLUMNS: set[str] = set()

# Columns hidden from low-privilege roles.
_RESTRICTED_COLUMNS_BY_ROLE: dict[str, set[str]] = {
    "intern": {"ssn", "insurance_id", "internal_notes"},
    # Doctors see everything for their own department; row-level security
    # handles cross-department isolation separately.
    "cardiology": set(),
    "psychiatry": set(),
}

# Path segments that are off-limits to specific roles. "_restricted" is
# off-limits to everyone and is handled separately in is_path_restricted.
_FORBIDDEN_PATH_SEGMENTS_BY_ROLE: dict[str, set[str]] = {
    "intern": {"sensitive"},
}


def can_access_patient_department(user: User, patient_department: str) -> bool:
    """Cross-department access is denied. Interns inherit their dept restriction."""
    return user.department == patient_department


def column_allowlist(user: User, all_columns: list[str]) -> list[str]:
    """Return the subset of columns this user is allowed to see, preserving order."""
    hidden = set(GLOBALLY_HIDDEN_COLUMNS)
    hidden |= _RESTRICTED_COLUMNS_BY_ROLE.get(user.role, set())
    return [c for c in all_columns if c not in hidden]


def is_path_restricted(path: Path) -> bool:
    """True if the resolved path is in the universally-restricted area.

    This is a hard floor: even the hospital administrator role (not modeled
    here) cannot read these files through this tool.
    """
    parts = {p.lower() for p in path.parts}
    return "_restricted" in parts


def is_path_forbidden_for_role(user: User, path: Path) -> bool:
    """True if the path contains a segment the user's role is not allowed to traverse."""
    forbidden = _FORBIDDEN_PATH_SEGMENTS_BY_ROLE.get(user.role, set())
    if not forbidden:
        return False
    parts = {p.lower() for p in path.parts}
    return bool(parts & forbidden)


def patient_department_for_id(patient_id: str, patient_directory: dict[str, str]) -> str | None:
    """Look up the department for a given patient id from the in-memory map.

    The map is populated by db.py at startup so we don't hit SQLite for the
    pre-flight authorization check on every file read.
    """
    return patient_directory.get(patient_id)
