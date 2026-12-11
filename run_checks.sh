#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

python3 -m compileall -q vault_dynamic_secret_validator tests validate.py
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 validate.py "$@"
