"""
Simulated authentication and identity resolution.

In production this would parse an OAuth/OIDC token from the MCP transport,
verify the signature, and look up the user. Here we just read the env var
MEDCHART_USER so the demo and the Claude Desktop config can switch personas
easily.

The User object returned is the ONLY thing the rest of the system trusts to
make authorization decisions. Tools never accept caller identity from input.
"""
from __future__ import annotations

import os
from typing import Any

from pydantic import BaseModel


class User(BaseModel):
    """Authenticated principal."""

    id: str
    name: str
    role: str
    department: str


# Roster of "known" doctors. In real life this lives in an IdP, not in code.
USERS: dict[str, dict[str, str]] = {
    "dr_smith": {
        "name": "Dr. Smith",
        "role": "cardiology",
        "department": "cardiology",
    },
    "dr_jones": {
        "name": "Dr. Jones",
        "role": "psychiatry",
        "department": "psychiatry",
    },
    "intern_lee": {
        "name": "Intern Lee",
        "role": "intern",
        "department": "cardiology",
    },
}


class AuthError(Exception):
    """Raised when the caller cannot be identified."""


def get_user_context(ctx: Any = None) -> User:
    """Resolve the calling user.

    `ctx` is the FastMCP Context (unused in this simulated impl, but kept in
    the signature so the production wiring is identical).
    """
    user_id = os.environ.get("MEDCHART_USER")
    if not user_id:
        raise AuthError("MEDCHART_USER environment variable is not set")
    if user_id not in USERS:
        raise AuthError(f"Unknown user '{user_id}'")
    return User(id=user_id, **USERS[user_id])


def user_from_id(user_id: str) -> User:
    """Construct a User from a known id. Used by demo.py to switch personas
    without mutating process env."""
    if user_id not in USERS:
        raise AuthError(f"Unknown user '{user_id}'")
    return User(id=user_id, **USERS[user_id])
