# MigrationGuard Architecture

## Source Modules

- `src/migrationguard/__init__.py`
- `src/migrationguard/cli.py`
- `src/migrationguard/rules.py`
- `src/migrationguard/scanner.py`

## Design Principles
- Zero external runtime dependencies (Python standard library only where applicable).
- Deterministic exit codes (`0` pass, non-zero fail) for CI/CD integration.
- Machine-readable JSON output alongside human-readable terminal summaries.
