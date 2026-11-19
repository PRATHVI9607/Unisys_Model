#!/usr/bin/env bash
# Closes the step 7b enforce window as early as possible (k3d-kubeheal only).
# Returns the mode to test through the dashboard kill-switch API (ledgered, actor-attributed) as soon as the prod
# baseline candidate is resolved (approved, rejected or gone), or after MAX_S seconds. The independent dead-man
# (demo/scripts/deadman_test_mode.ps1) is the backstop and is NOT replaced by this script.
# Usage: window_watch.sh <max_seconds>
set -u
MAX_S="${1:-240}"
K="kubectl --context k3d-kubeheal"
TOK=$($K -n kubeheal get secret kubeheal-dashboard-admin -o jsonpath='{.data.token}' | base64 -d)
api() { curl -s -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" "$@"; }
START=$(date +%s); REASON="timeout"
echo "WATCH START $(date -u +%FT%TZ) max_s=$MAX_S"
while [ $(( $(date +%s) - START )) -lt "$MAX_S" ]; do
  COUNT=$(api http://localhost:8500/api/baseline-candidates | python -c "import sys,json;d=json.load(sys.stdin);print(sum(1 for c in d['candidates'] if c['namespace']=='prod' and c['deployment']=='victim-app'))" 2>/dev/null || echo "err")
  if [ "$COUNT" = "0" ]; then REASON="candidate_resolved"; break; fi
  sleep 2
done
echo "WATCH CLOSING reason=$REASON $(date -u +%FT%TZ)"
api -X POST -d '{"mode":"test"}' http://localhost:8500/api/kill-switch; echo
echo "WATCH END mode=$($K -n kubeheal get cm kubeheal-mode -o jsonpath='{.data.mode}') $(date -u +%FT%TZ)"
