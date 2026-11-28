# MigrationGuard

Zero-dependency SQL migration safety analyzer and sequence linter for CI/CD pipelines.

## Features

- **Destructive-change detection (`HIGH`)** — Flags `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, and `DELETE`/`UPDATE` statements missing a `WHERE` clause.
- **Lock & downtime risk checks (`MEDIUM`)** — Flags `ADD COLUMN ... NOT NULL` without `DEFAULT`, `ALTER COLUMN TYPE`, and PostgreSQL `CREATE INDEX` without `CONCURRENTLY`.
- **Sequence & hygiene validation (`LOW`/`MEDIUM`)** — Detects non-sequential migration numbers, duplicate version prefixes, and missing `IF EXISTS` / `IF NOT EXISTS` guards.
- **Comment & string-literal immunity** — Strips SQL comments (`--`, `/* ... */`) and quoted literals before analysis to prevent false positives.
- **CI-ready outputs** — Supports `--json`, `--markdown` (for PR comments), and configurable `--fail-on high|medium|low` exit gates.

## Installation

```bash
pip install -e .
```

## Usage

```bash
# Scan a migrations directory (fails on HIGH severity by default)
migrationguard check migrations/

# Emit a Markdown PR review table and fail on MEDIUM or higher
migrationguard check migrations/ --dialect postgres --fail-on medium --markdown
```

## CI Integration

A ready-to-use GitHub Actions workflow is included in [`docs/ci.yml`](docs/ci.yml).
