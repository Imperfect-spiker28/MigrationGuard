"""SQL tokenization and migration safety rules."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str  # HIGH | MEDIUM | LOW
    message: str
    remediation: str


def strip_sql_comments_and_strings(sql: str) -> str:
    """Replace comments and quoted string literals with spaces while preserving newlines."""
    out: List[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        # Line comment --
        if ch == "-" and nxt == "-":
            while i < n and sql[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if sql[i] == "\n" else " ")
                i += 1
            continue

        # Single-quoted string literal '...'
        if ch == "'":
            out.append("'")
            i += 1
            while i < n:
                c = sql[i]
                if c == "'" and i + 1 < n and sql[i + 1] == "'":
                    out.append("  ")
                    i += 2
                    continue
                if c == "'":
                    out.append("'")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def split_statements(cleaned_sql: str) -> List[tuple[int, str]]:
    """Split SQL into (start_line, statement_text) pairs."""
    statements: List[tuple[int, str]] = []
    buf: List[str] = []
    start_line = 1
    current_line = 1
    has_non_ws = False

    for ch in cleaned_sql:
        if not has_non_ws and not ch.isspace() and ch != ";":
            start_line = current_line
            has_non_ws = True

        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append((start_line, stmt))
            buf.clear()
            has_non_ws = False
        else:
            buf.append(ch)

        if ch == "\n":
            current_line += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append((start_line, tail))

    return statements


def analyze_sql(file_label: str, raw_sql: str, dialect: str = "postgres") -> List[Finding]:
    """Analyze SQL migration content and return safety findings."""
    cleaned = strip_sql_comments_and_strings(raw_sql)
    findings: List[Finding] = []

    for line_no, stmt in split_statements(cleaned):
        norm = " ".join(stmt.split())
        upper = norm.upper()

        if re.search(r"\bDROP\s+TABLE\b", upper):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG001",
                    severity="HIGH",
                    message="Destructive DROP TABLE statement detected.",
                    remediation="Deprecate or rename the table in a prior release before dropping it.",
                )
            )

        if re.search(r"\bALTER\s+TABLE\b.*\bDROP\s+COLUMN\b", upper):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG002",
                    severity="HIGH",
                    message="Destructive DROP COLUMN statement detected.",
                    remediation="Stop reading/writing the column in application code first, then drop in a follow-up migration.",
                )
            )

        if re.search(r"\bTRUNCATE\b", upper):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG003",
                    severity="HIGH",
                    message="TRUNCATE wipes all table rows irreversibly.",
                    remediation="Use a scoped DELETE or archival workflow with backups.",
                )
            )

        if re.match(r"^(DELETE\s+FROM|UPDATE)\b", upper) and not re.search(r"\bWHERE\b", upper):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG004",
                    severity="HIGH",
                    message="Unbounded DELETE/UPDATE without a WHERE clause.",
                    remediation="Add an explicit WHERE predicate or batching filter.",
                )
            )

        if (
            re.search(r"\bALTER\s+TABLE\b.*\bADD\s+(?:COLUMN\s+)?\w+.*\bNOT\s+NULL\b", upper)
            and not re.search(r"\bDEFAULT\b", upper)
        ):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG005",
                    severity="MEDIUM",
                    message="ADD COLUMN ... NOT NULL without a DEFAULT fails on non-empty tables.",
                    remediation="Add a DEFAULT value, or add the column nullable, backfill, and set NOT NULL.",
                )
            )

        if re.search(r"\bALTER\s+TABLE\b.*\bALTER\s+COLUMN\b.*\bTYPE\b", upper):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG006",
                    severity="MEDIUM",
                    message="ALTER COLUMN TYPE may acquire an ACCESS EXCLUSIVE table rewrite lock.",
                    remediation="Use expand-and-contract (new column + dual-write + backfill) for large tables.",
                )
            )

        if dialect == "postgres" and re.search(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b", upper) and not re.search(
            r"\bCONCURRENTLY\b", upper
        ):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG007",
                    severity="MEDIUM",
                    message="PostgreSQL CREATE INDEX without CONCURRENTLY blocks writes.",
                    remediation="Use CREATE INDEX CONCURRENTLY (outside a transaction block).",
                )
            )

        if re.search(r"\bCREATE\s+TABLE\b", upper) and not re.search(r"\bIF\s+NOT\s+EXISTS\b", upper):
            findings.append(
                Finding(
                    file=file_label,
                    line=line_no,
                    rule_id="MG008",
                    severity="LOW",
                    message="CREATE TABLE without IF NOT EXISTS is not idempotent.",
                    remediation="Consider adding IF NOT EXISTS where supported.",
                )
            )

    return findings
