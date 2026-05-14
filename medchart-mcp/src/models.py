"""
Pydantic input/output models for MedChart MCP tools.

These models are the FIRST line of defense. FastMCP runs Pydantic validation
before the tool body executes, so malformed inputs (path traversal strings,
wrong query types, oversized fields) never reach our code.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# read_lab_report
# ---------------------------------------------------------------------------


class ReadLabReportInput(BaseModel):
    """Input schema for the read_lab_report tool.

    Security choices encoded here:
      - patient_id must match a strict pattern (no traversal, no nulls)
      - report_name has a length cap and rejects any path-relevant characters
        BEFORE the tool body runs. Defense in depth: the tool also resolves
        the final path and re-checks it against the allowed root.
    """

    patient_id: str = Field(
        ...,
        pattern=r"^patient_\d{3}$",
        description="Patient identifier, e.g. 'patient_001'.",
    )
    report_name: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description="Filename of the report, e.g. 'bloodwork_2024-01.txt'.",
    )

    @field_validator("report_name")
    @classmethod
    def _no_path_chars(cls, v: str) -> str:
        forbidden = ("..", "/", "\\", "\x00", "~")
        if any(c in v for c in forbidden):
            raise ValueError(
                "report_name must not contain path separators, parent refs, or null bytes"
            )
        return v


# ---------------------------------------------------------------------------
# create_lab_report
# ---------------------------------------------------------------------------


class CreateLabReportInput(BaseModel):
    """Input schema for the create_lab_report tool.

    The tool always writes to ``<patient_id>/<report_name>.txt``; the ``.txt``
    suffix is appended by the tool, so callers pass only the base name.
    Same patient_id / report_name validation as the read tool.
    """

    patient_id: str = Field(
        ...,
        pattern=r"^patient_\d{3}$",
        description="Patient identifier, e.g. 'patient_001'.",
    )
    report_name: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description="Base filename for the report (no extension), e.g. 'bloodwork_2024-01'.",
    )
    content: str = Field(
        ...,
        min_length=1,
        max_length=1_000_000,
        description="Lab report body to write to disk.",
    )

    @field_validator("report_name")
    @classmethod
    def _no_path_chars(cls, v: str) -> str:
        forbidden = ("..", "/", "\\", "\x00", "~")
        if any(c in v for c in forbidden):
            raise ValueError(
                "report_name must not contain path separators, parent refs, or null bytes"
            )
        return v


# ---------------------------------------------------------------------------
# query_patient_db
# ---------------------------------------------------------------------------


class QueryPatientDBInput(BaseModel):
    """Input schema for the query_patient_db tool.

    Notably, query_type is a Literal — Pydantic rejects anything outside the
    fixed set. There is NO field for raw SQL. The tool layer maps each
    query_type to a hand-written parameterized statement.
    """

    query_type: Literal["get_patient", "list_my_patients", "search_diagnosis"]
    params: dict[str, Any] = Field(default_factory=dict)


class QueryPatientDBOutput(BaseModel):
    """Return shape for query_patient_db. Keeps the contract explicit."""

    rows: list[dict[str, Any]]
    row_count: int
    truncated: bool = False
    warning: str | None = None
