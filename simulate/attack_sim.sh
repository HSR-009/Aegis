#!/usr/bin/env bash
# Guided Aegis v1.1 acceptance test; no credential lists or embedded credentials.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec python3 -m simulate.validate_live "$@"
