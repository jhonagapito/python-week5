"""
Structured audit logging.

Every authorization decision (allowed or denied) is recorded as a JSON event.
In a real deployment this would feed a SIEM (Splunk, Sentinel, etc.).
For the demo we keep an in-memory list AND append to a JSONL file on disk.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

# In-memory log so demo.py can render the trail at the end of the run.
AUDIT_LOG: list[dict[str, Any]] = []

# Disk sink. Resolved lazily so test runs in tmp dirs work too.
_DEFAULT_LOG_PATH = Path(__file__).resolve().parents[2] / "data" / "audit.log"


def _log_path() -> Path:
    override = os.environ.get("MEDCHART_AUDIT_LOG")
    return Path(override) if override else _DEFAULT_LOG_PATH


def audit(event: dict[str, Any]) -> dict[str, Any]:
    """Record one audit event.

    Every event gets a timestamp injected. Callers should populate at minimum:
      - actor: user id making the call
      - tool:  which MCP tool was invoked
      - action: what was attempted (e.g. 'read_file', 'query_db')
      - decision: 'allowed' | 'denied'
      - reason: short machine-readable code (e.g. 'rbac_denied')

    Returns the enriched event so callers can both log and inspect it.
    """
    enriched = {"ts": time.time(), **event}
    AUDIT_LOG.append(enriched)
    try:
        path = _log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(enriched) + "\n")
    except OSError:
        # Never let logging take down the tool call.
        pass
    return enriched


def clear_audit_log() -> None:
    """Reset the in-memory log. Useful between demo scenarios and in tests."""
    AUDIT_LOG.clear()


def dump_audit_log() -> list[dict[str, Any]]:
    """Return a copy of the in-memory audit trail for display."""
    return list(AUDIT_LOG)
