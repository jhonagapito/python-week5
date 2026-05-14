"""Unit tests for the RBAC policy module."""
from __future__ import annotations

from pathlib import Path

import pytest

from src.security.auth import User
from src.security import policy


@pytest.fixture
def cardiologist() -> User:
    return User(id="dr_smith", name="Dr. Smith", role="cardiology", department="cardiology")


@pytest.fixture
def psychiatrist() -> User:
    return User(id="dr_jones", name="Dr. Jones", role="psychiatry", department="psychiatry")


@pytest.fixture
def intern() -> User:
    return User(id="intern_lee", name="Intern Lee", role="intern", department="cardiology")


# ---- can_access_patient_department -----------------------------------------


def test_same_department_allowed(cardiologist: User) -> None:
    assert policy.can_access_patient_department(cardiologist, "cardiology") is True


def test_cross_department_denied(cardiologist: User) -> None:
    assert policy.can_access_patient_department(cardiologist, "psychiatry") is False


def test_intern_inherits_department(intern: User) -> None:
    assert policy.can_access_patient_department(intern, "cardiology") is True
    assert policy.can_access_patient_department(intern, "psychiatry") is False


# ---- column_allowlist ------------------------------------------------------


def test_doctor_sees_all_columns(cardiologist: User) -> None:
    cols = ["id", "name", "ssn", "insurance_id", "internal_notes"]
    assert policy.column_allowlist(cardiologist, cols) == cols


def test_intern_hides_sensitive_columns(intern: User) -> None:
    cols = ["id", "name", "ssn", "insurance_id", "internal_notes", "diagnosis"]
    visible = policy.column_allowlist(intern, cols)
    assert "ssn" not in visible
    assert "insurance_id" not in visible
    assert "internal_notes" not in visible
    assert "diagnosis" in visible  # interns may still see diagnosis
    assert "name" in visible


def test_column_allowlist_preserves_order(cardiologist: User) -> None:
    cols = ["z", "a", "m"]
    assert policy.column_allowlist(cardiologist, cols) == ["z", "a", "m"]


# ---- is_path_restricted ----------------------------------------------------


def test_restricted_area_blocked_for_everyone() -> None:
    p = Path("/srv/medchart/data/lab_reports/_restricted/board_minutes.txt")
    assert policy.is_path_restricted(p) is True


def test_normal_path_not_restricted() -> None:
    p = Path("/srv/medchart/data/lab_reports/patient_001/bloodwork.txt")
    assert policy.is_path_restricted(p) is False


# ---- is_path_forbidden_for_role --------------------------------------------


def test_intern_blocked_from_sensitive_subtree(intern: User) -> None:
    p = Path("/srv/medchart/data/lab_reports/sensitive/special_case.txt")
    assert policy.is_path_forbidden_for_role(intern, p) is True


def test_doctor_not_blocked_from_sensitive(cardiologist: User) -> None:
    p = Path("/srv/medchart/data/lab_reports/sensitive/special_case.txt")
    assert policy.is_path_forbidden_for_role(cardiologist, p) is False


# ---- patient_department_for_id --------------------------------------------


def test_patient_directory_lookup_hit() -> None:
    directory = {"patient_001": "cardiology", "patient_003": "psychiatry"}
    assert policy.patient_department_for_id("patient_001", directory) == "cardiology"


def test_patient_directory_lookup_miss() -> None:
    directory = {"patient_001": "cardiology"}
    assert policy.patient_department_for_id("patient_999", directory) is None
