#!/usr/bin/env bash
set -euo pipefail
echo 'Running MigrationGuard checks'
pytest -q
