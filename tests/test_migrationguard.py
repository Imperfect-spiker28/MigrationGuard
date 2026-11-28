"""Tests for MigrationGuard."""

from __future__ import annotations

import json
from pathlib import Path

from migrationguard.cli import main
from migrationguard.rules import analyze_sql
from migrationguard.scanner import scan_paths


def test_safe_migration_has_zero_findings() -> None:
    sql = """
    -- DROP TABLE should_be_ignored_in_comment;
    CREATE TABLE IF NOT EXISTS accounts (
      id BIGSERIAL PRIMARY KEY,
      note TEXT DEFAULT 'DROP TABLE inside string literal'
    );
    CREATE INDEX CONCURRENTLY idx_accounts_id ON accounts (id);
    """
    findings = analyze_sql("001_init.sql", sql, dialect="postgres")
    assert findings == []


def test_detects_destructive_and_lock_risks() -> None:
    sql = """
    ALTER TABLE users ADD COLUMN org_id BIGINT NOT NULL;
    CREATE INDEX idx_users_org ON users (org_id);
    DELETE FROM audit_logs;
    DROP TABLE old_events;
    """
    findings = analyze_sql("002_risky.sql", sql, dialect="postgres")
    rule_ids = {f.rule_id for f in findings}
    assert {"MG001", "MG004", "MG005", "MG007"}.issubset(rule_ids)


def test_sequence_duplicate_and_gap_detection(tmp_path: Path) -> None:
    (tmp_path / "001_init.sql").write_text("CREATE TABLE IF NOT EXISTS a (id INT);", encoding="utf-8")
    (tmp_path / "001_dup.sql").write_text("CREATE TABLE IF NOT EXISTS b (id INT);", encoding="utf-8")
    (tmp_path / "003_gap.sql").write_text("CREATE TABLE IF NOT EXISTS c (id INT);", encoding="utf-8")

    report = scan_paths([tmp_path], dialect="sqlite")
    rule_ids = {f.rule_id for f in report.findings}
    assert "MG009" in rule_ids
    assert "MG010" in rule_ids


def test_cli_exit_codes_and_json_output(tmp_path: Path, capsys) -> None:
    safe_file = tmp_path / "001_safe.sql"
    safe_file.write_text("CREATE TABLE IF NOT EXISTS items (id INT);", encoding="utf-8")
    assert main(["check", str(safe_file), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["files_scanned"] == 1
    assert payload["findings"] == []

    unsafe_file = tmp_path / "002_unsafe.sql"
    unsafe_file.write_text("DROP TABLE items;", encoding="utf-8")
    assert main(["check", str(unsafe_file), "--fail-on", "high", "--markdown"]) == 1
    md = capsys.readouterr().out
    assert "MigrationGuard Report" in md
    assert "MG001" in md
