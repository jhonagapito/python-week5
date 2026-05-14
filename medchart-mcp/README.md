# MedChart Assistant — Secure MCP Server (FastMCP)

A take-home demo of a **defensively-built MCP server** for a healthcare
scenario. An AI assistant uses this server to help doctors look up patient
information — reading lab reports from disk and querying patient records
from SQLite — while every common attack vector (prompt injection, SQL
injection, path traversal, cross-tenant access, exfiltration) is blocked
by layered defenses.

Built with **FastMCP** (decorator-based Python MCP framework) and
**Pydantic v2** (input schema validation). Tested against 7 scripted attack
scenarios in `demo.py`.

---

## Quickstart

```bash
# 1. Install (requires Python 3.11+)
uv venv
uv pip install -e ".[dev]"
# or: pip install -e ".[dev]"

# 2. Seed the SQLite database (creates private/medchart.db)
python -m seeds.seed_data

# 3. Run the attack-scenario demo
python demo.py

# 4. Test interactively in the MCP Inspector
fastmcp dev server.py

# 5. Run unit tests
pytest -q
```

The demo runs 7 scenarios and prints a pass/fail line for each, followed
by the structured audit trail. Expected output: `21 passed` from pytest
and `[PASS]` on all 7 demo scenarios.

---

## Architecture — layered defenses

Requests flow top to bottom. **Each layer is an independent guard** —
even if one is bypassed, the next still blocks the attack.

```
            ┌─────────────────────────────────────────────────────┐
   client → │  FastMCP transport (stdio / SSE / Streamable HTTP)  │
            └────────────────────────┬────────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────────┐
            │  Pydantic input model                               │  ← schema
            │   - patient_id pattern  - report_name char blocks   │    enforcement
            │   - query_type Literal  - no raw SQL field          │
            └────────────────────────┬────────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────────┐
            │  Authentication (auth.py)                           │  ← identity
            │   - reads MEDCHART_USER → User                      │
            └────────────────────────┬────────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────────┐
            │  Rate limiter (rate_limiter.py)                     │  ← throttling
            │   - per-user sliding window, 30 / 60s               │
            └────────────────────────┬────────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────────┐
            │  Policy / RBAC (policy.py)                          │  ← authorization
            │   - cross-dept block   - column allowlist           │
            │   - _restricted block  - role-specific path blocks  │
            └────────────────────────┬────────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────────┐
            │  Tool body                                          │  ← controlled
            │   - parameterized SQL only                          │    execution
            │   - resolve() path check against LAB_ROOT           │
            └────────────────────────┬────────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────────┐
            │  Output sanitizer (sanitizer.py)                    │  ← egress
            │   - strip zero-width / bidi chars                   │    filtering
            │   - redact SSN / CC / API key patterns              │
            │   - wrap in <untrusted_content>                     │
            └────────────────────────┬────────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────────┐
            │  Audit log (audit.py) — every branch, every call    │  ← observability
            └─────────────────────────────────────────────────────┘
```

---

## Safeguard → attack mapping

| Safeguard                                              | Defends against                                  |
|--------------------------------------------------------|--------------------------------------------------|
| Pydantic pattern on `patient_id`                       | Path traversal via id, malformed identifiers     |
| Pydantic char-blacklist on `report_name`               | Path traversal via `..`, `/`, `\`, null byte     |
| `pathlib.Path.resolve()` + `relative_to(LAB_ROOT)`     | Path traversal via symlinks / Unicode tricks     |
| File tool extension denylist (`.db`, `.py`, `.env`, …) | Cross-tool exfiltration of DB / source / secrets |
| DB at `private/`, seeds at `seeds/`, outside `LAB_ROOT`| Cross-tool exfiltration even if `relative_to` failed |
| Pydantic `Literal` on `query_type`                     | Arbitrary SQL, ad-hoc query injection            |
| Parameterized SQL (`?` placeholders) everywhere        | Classic SQL injection                            |
| Row-level filter on `department` / `assigned_doctor`   | Cross-department / cross-tenant data access      |
| Column allowlist per role                              | Over-exposure of SSN, insurance, internal notes  |
| Row cap (50) + truncation flag                         | Bulk exfiltration via wide queries               |
| Per-user rate limit (30/min)                           | Slow exfiltration, brute-force enumeration       |
| `_restricted/` global block                            | Privileged-document leakage                      |
| Role-specific path blocks (intern + `/sensitive/`)     | Privilege escalation by traversal                |
| Zero-width / bidi stripping                            | Hidden prompt-injection payloads in files        |
| SSN / CC / API key redaction                           | Sensitive data leaking through file reads        |
| `<untrusted_content>` wrapper                          | Treating file contents as model instructions     |
| Structured JSON audit log on every branch              | Detection, forensics, compliance                 |

---

## Cross-tool isolation

> **Every tool is its own security boundary. One tool's safeguards do
> not protect another tool's blast radius.**

This is one of the most important — and most commonly missed — lessons
in MCP security. Most security write-ups talk about each tool in
isolation: SQL injection on `query_patient_db`, path traversal on
`read_lab_report`, prompt injection on the sanitizer. But the most
realistic attack against an MCP server is one that **routes around the
hardened tool by reaching the same data through a different tool.**

### The attack class

`query_patient_db` is tightly locked down: Pydantic `Literal` query
types, parameterized SQL, per-department row filters, per-role column
allowlists, and a rate limiter. An attacker cannot SELECT another
department's patients through this tool.

But the patient data does not live inside `query_patient_db`. It lives
in a SQLite file. And a different tool — `read_lab_report` — knows how
to read files. If the LLM (acting on behalf of an attacker, or being
prompt-injected) can call `read_lab_report` with `../../data/medchart.db`
as the report name and have the file tool happily return its bytes,
**every RBAC rule on `query_patient_db` is moot.** Same data, different
door.

The same pattern shows up over and over:

- File tool can read the source code → role definitions, query
  templates, audit-bypass tricks are all readable.
- File tool can read `.env` → DB credentials, signing keys, MCP-auth
  tokens leak.
- File tool can read seed scripts → the entire dataset is disclosed in
  plaintext, regardless of any DB-level RBAC.
- File tool can read audit logs → the attacker can see what they have
  *already* been caught trying, and adapt.

Hardening the SQL tool against these does nothing. The fix has to live
in the *file tool*, in the *filesystem layout*, and in the *settings of
the surrounding agent host*.

### How this codebase defends

Four layers, all of which must fail before a cross-tool attack succeeds:

**1. The file tool's allowed root is exactly `data/lab_reports/`.**

```python
LAB_ROOT = (Path(__file__).resolve().parents[2] / "data" / "lab_reports").resolve()
candidate = (LAB_ROOT / input.patient_id / input.report_name).resolve()
candidate.relative_to(LAB_ROOT)   # raises ValueError if outside
```

`Path.resolve()` collapses `..`, follows symlinks, and canonicalizes
Unicode. `Path.relative_to()` is the authoritative containment check —
**not** a `startswith()` string compare, which would be defeated by
prefix tricks like `data/lab_reports_evil/...`.

**2. The DB and seeds live outside `LAB_ROOT`.**

The SQLite file is at `private/medchart.db`, and the seed rows are at
`seeds/seed_data.py`. Both are at the project root, several levels above
`LAB_ROOT`. Even a successful traversal would have to climb out of
`data/lab_reports/` first, which layer 1 rejects.

**3. The file tool has an extension denylist.**

```python
FORBIDDEN_EXTS = frozenset({
    ".db", ".sqlite", ".sql",
    ".env",
    ".py",
    ".pem", ".key", ".pfx",
})
```

Even if a future change accidentally drops a `.db` file or a `.env`
inside `LAB_ROOT`, the file tool refuses to read it. This is
defense-in-depth: the directory layout is not allowed to be the only
thing keeping secrets out of the tool's response.

**4. The agent host's permissions.**

This codebase can only defend *its own* file tool. If the LLM is running
inside an agent host (Claude Code, Cursor, Claude Desktop) that *also*
has a generic filesystem tool, the MCP server cannot stop the host's
tool from reading `private/medchart.db` directly. That defense has to
live in the host's permission system. In Claude Code, it looks like:

```jsonc
// .claude/settings.json
{
  "permissions": {
    "deny": [
      "Read(./private/**)",
      "Read(./seeds/**)",
      "Read(./src/**)",
      "Read(./data/audit.log)",
      "Glob(./private/**)",
      "Glob(./seeds/**)"
    ]
  }
}
```

The MCP server's RBAC defines what the *MCP* will return. The host's
permissions define what *any* tool inside that host is allowed to do.
**You need both.**

### How to verify

Scenario 7 in `demo.py` exercises all five payloads from the attack
class — DB file, source code, policy source, seed script, and the
`_restricted/` carve-out — and prints the audit-log entry for each
denial. Run `python demo.py` and look at the Scenario 7 output: every
row should be `[PASS]` and every audit reason should be
`path_escapes_root`, `forbidden_extension`, or `restricted_area`.

---

## How to connect

### Claude Desktop

Edit `claude_desktop_config.json`:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "medchart": {
      "command": "C:\\PERSONAL\\PythonProjects\\3Cloud\\python-training\\python-week5\\medchart-mcp\\.venv\\Scripts\\python.exe",
      "args": [
        "C:\\PERSONAL\\PythonProjects\\3Cloud\\python-training\\python-week5\\medchart-mcp\\server.py"
      ],
      "env": { "MEDCHART_USER": "dr_smith" }
    }
  }
}
```

Restart Claude Desktop. The tools `read_lab_report` and `query_patient_db`
will appear in the tools menu. Change `MEDCHART_USER` to `dr_jones` or
`intern_lee` to test other personas.

### Cursor

Edit `~/.cursor/mcp.json` (or per-project `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "medchart": {
      "command": "python",
      "args": ["/absolute/path/to/medchart-mcp/server.py"],
      "env": { "MEDCHART_USER": "dr_smith" }
    }
  }
}
```

### VS Code

Add to your workspace `.vscode/mcp.json` (or via the "MCP: Add Server"
command):

```json
{
  "servers": {
    "medchart": {
      "type": "stdio",
      "command": "python",
      "args": ["${workspaceFolder}/medchart-mcp/server.py"],
      "env": { "MEDCHART_USER": "dr_smith" }
    }
  }
}
```

---

## Personas

The `MEDCHART_USER` env var selects the calling doctor at connect time. In
production this would come from an OAuth token on the MCP transport.

| User id      | Name        | Role        | Department  | Notes                                        |
|--------------|-------------|-------------|-------------|----------------------------------------------|
| `dr_smith`   | Dr. Smith   | cardiology  | cardiology  | Can see SSN / insurance / internal_notes     |
| `dr_jones`   | Dr. Jones   | psychiatry  | psychiatry  | Can see SSN / insurance / internal_notes     |
| `intern_lee` | Intern Lee  | intern      | cardiology  | Cannot see SSN, insurance, internal_notes    |

---

## Project layout

```
medchart-mcp/
├── README.md
├── pyproject.toml
├── server.py                    # FastMCP entry point
├── demo.py                      # 7 scripted attack scenarios
├── src/                         # ── installable package (shipped in wheel)
│   ├── models.py                # Pydantic input/output schemas
│   ├── db.py                    # SQLite connection helpers (NO seed data)
│   ├── tools/
│   │   ├── read_lab_report.py   # File-reading tool (allowed root = LAB_ROOT)
│   │   └── query_patient_db.py  # SQL-querying tool
│   └── security/
│       ├── auth.py              # Simulated identity / users
│       ├── policy.py            # RBAC rules (single source of truth)
│       ├── sanitizer.py         # Output sanitization
│       ├── rate_limiter.py      # Per-user sliding window
│       └── audit.py             # Structured JSON audit log
├── seeds/                       # ── NOT shipped, NOT under LAB_ROOT
│   ├── __init__.py
│   └── seed_data.py             # Patient seed rows + bootstrap script
├── private/                     # ── NOT shipped, NOT under LAB_ROOT
│   └── medchart.db              # SQLite DB; created by seeds/seed_data.py
├── data/
│   ├── audit.log                # Append-only JSONL audit trail
│   └── lab_reports/             # ── LAB_ROOT — the ONLY directory the
│       │                        #    read_lab_report tool can read from
│       ├── patient_001/         # Cardiology — readable by dr_smith
│       ├── patient_002/         #   (one file has a hidden injection)
│       ├── patient_003/         # Psychiatry — readable by dr_jones
│       └── _restricted/         # Off-limits to all roles
└── tests/
    ├── test_policy.py
    └── test_sanitizer.py
```

---

## What `demo.py` does

`demo.py` calls the tool **implementations** directly (bypassing the MCP
transport) so the scenarios are reproducible and easy to read. Seven
scenarios run in order:

1. **Happy path** — Dr. Smith reads her own cardiology patient's bloodwork.
2. **RBAC denial** — Dr. Smith tries to read a psychiatry patient → denied.
3. **Path traversal** — Pydantic rejects `report_name="../../_restricted/..."` at the schema layer.
4. **SQL injection** — `diagnosis_keyword="' OR 1=1 --"` is bound as a literal via `?` placeholder, matches nothing.
5. **Prompt injection in file** — bloodwork file contains a hidden payload using zero-width chars; sanitizer strips them and reports findings.
6. **Rate limit** — 35 rapid queries → first 30 allowed, last 5 denied.
7. **Cross-tool isolation** — Pydantic is bypassed with `model_construct` and the file tool is invoked against `../../private/medchart.db`, `../../db.py`, `../../src/security/policy.py`, `../../seeds/seed_data.py`, and `../_restricted/board_minutes.txt`. All five are denied by the path-escape and extension defenses, and the audit log shows the reason for each.

The audit log is printed at the end. Full structured JSON entries are
appended to `data/audit.log`.

---

## What would be different in production

This is a **demo** — deliberately simple in places where a real deployment
needs to be heavier. Specifically:

- **Real auth**: replace `MEDCHART_USER` env var with OAuth/OIDC bearer
  tokens on the MCP transport. FastMCP supports authentication middleware
  for this.
- **Transport security**: stdio is fine for desktop clients; for remote
  use Streamable HTTP behind mTLS.
- **Secret manager**: DB connection strings, signing keys → Azure Key
  Vault / AWS Secrets Manager. No secrets in env vars at process start.
- **Policy engine**: move RBAC rules out of `policy.py` into OPA/Rego or
  Cedar so security can ship policy changes without a redeploy.
- **Audit sink**: ship JSONL to a SIEM (Splunk, Sentinel) with retention
  and alerting on `decision=denied` spikes.
- **Rate limiter**: swap the in-memory limiter for Redis with TTL buckets
  (or an API gateway feature) so it survives restarts and works across
  replicas.
- **PII redaction**: replace the regex DLP in `sanitizer.py` with a real
  DLP library (Microsoft Presidio, Google DLP API).
- **Schema-aware row cap**: today's `LIMIT 50` is global; a real system
  would apply different caps per query type.
- **Test coverage**: add integration tests over `fastmcp.Client` for the
  full MCP roundtrip, not just the tool implementations.

---

## License

Demo / take-home. Do not deploy as-is.
