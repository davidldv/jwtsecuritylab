#!/usr/bin/env bash
# Run every attack against the vulnerable API and then show that the secure
# API resists the same payloads.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

banner() { echo; echo "========================================"; echo "$1"; echo "========================================"; }

for f in "$HERE"/0*.sh; do
  banner "VULNERABLE → $(basename "$f")"
  BASE="${VULN_BASE:-http://localhost:4000}" bash "$f" || true
done

banner "Re-running every attack against the SECURE API (all should fail)"
for f in "$HERE"/0*.sh; do
  echo "--- $(basename "$f") vs secure"
  BASE="${SECURE_BASE:-http://localhost:4001}" bash "$f" || true
  echo
done
