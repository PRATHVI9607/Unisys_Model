#!/usr/bin/env bash
# Live demo, step by step: run with no arguments and press Enter for each scenario (installed KubeHeal on k3d).
#   ./deploy/scripts/demo-control.sh          guided: attack -> bad image -> kill switch, Enter between steps
# Single steps, any time:
#   prepare | attack | break | observe | enforce | status | reset
# Only touches khe-live-* namespaces. Keep the dashboard (http://localhost:8080) open next to it;
# the kill switch steps need its port-forward on localhost:8080.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$ROOT"
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/kubeheal-k3d.yaml}"
[[ $(kubectl config current-context 2>/dev/null) == k3d-kubeheal ]] || { echo "Not on the k3d-kubeheal cluster."; exit 1; }
source deploy/scripts/lib/redis.sh
CHAOS=kubeheal.invalid/chaos:v5 KH=kubeheal ATK=khe-live-attack PAT=khe-live-patch
B=$'\e[1m' G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' N=$'\e[0m'

ok()   { echo "  ${G}✔ $*${N}"; }
warn() { echo "  ${Y}! $*${N}"; }
fail() { echo "  ${R}✘ $*${N}"; }
rc()   { kubectl exec -i -n "$KH" $(kh_redis_target) -- redis-cli --raw "$@" 2>/dev/null; }
ns()   { kubectl get ns "$1" >/dev/null 2>&1 || { kubectl create ns "$1" >/dev/null && kubectl label ns "$1" kubeheal.io/namespace-tier=prod >/dev/null; }; }
# newest fusion outcome for namespace $1 since epoch-ms $2 ("" if none)
outcome() {
  rc XREVRANGE kubeheal.actions + "$2" COUNT 200 | awk -v ns="$1" '
    /^[0-9]+-[0-9]+$/ {if (n == ns && o != "") {print o; exit} n = ""; o = ""; k = ""; next}
    k == "" {k = $0; next} {if (k == "namespace") n = $0; if (k == "outcome") o = $0; k = ""}
    END {if (n == ns && o != "") print o}' | head -1
}
now_ms() { date +%s%3N; }
secs()   { awk -v a="$1" -v b="$(now_ms)" 'BEGIN {printf "%.1f", (b - a) / 1000}'; }

prepare() {
  ns $PAT
  if ! kubectl get deploy web -n $PAT >/dev/null 2>&1; then
    kubectl create deploy web -n $PAT --image=$CHAOS -- sleep 86400 >/dev/null
    kubectl patch deploy web -n $PAT -p '{"spec":{"template":{"spec":{"containers":[{"name":"chaos","imagePullPolicy":"IfNotPresent","resources":{"requests":{"cpu":"100m","memory":"64Mi"},"limits":{"cpu":"500m","memory":"128Mi"}}}]}}}}' >/dev/null
  fi
  kubectl rollout status deploy/web -n $PAT --timeout=120s >/dev/null || { fail "app did not start"; return 1; }
  for _ in $(seq 90); do [[ $(rc EXISTS "kubeheal:baseline:$PAT:web") == 1 ]] && { ok "app 'web' running, KubeHeal has learned its good version"; return 0; }; sleep 2; done
  fail "KubeHeal did not learn the app's good version in 3 min"; return 1
}

start_attack() {
  ns $ATK
  kubectl delete pod detection-test-workload -n $ATK --ignore-not-found --wait=true >/dev/null
  kubectl apply -n $ATK -f - >/dev/null <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: victim-data}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
YAML
  sed "s/namespace: demo/namespace: $ATK/" deploy/chaos/chaos-pods.yaml | kubectl apply -f - >/dev/null
}

attack() {
  local t0; t0=$(now_ms); start_attack
  echo "  ransomware-like pod started: it encrypts files in its own volume"
  for _ in $(seq 120); do
    if ! kubectl get pod detection-test-workload -n $ATK >/dev/null 2>&1; then ok "attack stopped: pod frozen and killed $(secs "$t0") s after start"; return 0; fi
    [[ $(outcome $ATK "$t0") == would_kill ]] && { warn "kill switch is on observe: only logged as would_kill"; return 0; }
    sleep 1
  done
  fail "pod still running after 2 min"; return 1
}

break_app() {
  kubectl get deploy web -n $PAT >/dev/null 2>&1 || prepare || return 1
  local t0; t0=$(now_ms)
  kubectl set image deploy/web -n $PAT "*=kubeheal.invalid/chaos:broken" >/dev/null
  echo "  pushed a broken image to app 'web' (it cannot start)"
  for _ in $(seq 150); do
    [[ $(kubectl get deploy web -n $PAT -o jsonpath='{.spec.template.spec.containers[0].image}') == "$CHAOS" ]] && { ok "fixed: rolled back to the good version $(secs "$t0") s after the break"; return 0; }
    sleep 2
  done
  fail "not rolled back after 5 min"; return 1
}

mode() {
  local tok; tok=$(kubectl get secret kubeheal-admin -n "$KH" -o jsonpath='{.data.token}' | base64 -d)
  curl -sf -m10 -X POST -H "Host: localhost" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' -H 'X-KubeHeal-CSRF: 1' \
    -d "{\"mode\":\"$1\",\"reason\":\"live demo\"}" http://127.0.0.1:8080/api/mode >/dev/null \
    || { fail "kill switch failed: is the dashboard port-forward on localhost:8080 running?"; return 1; }
  sleep 2; ok "kill switch: $1"
}

observe_attack() {
  mode observe || return 1
  local t0; t0=$(now_ms); start_attack
  echo "  same attack again, with the kill switch on observe"
  for _ in $(seq 120); do
    if [[ $(outcome $ATK "$t0") == would_kill ]]; then
      kubectl get pod detection-test-workload -n $ATK >/dev/null 2>&1 && ok "detected, logged as 'would kill', pod left running (nothing touched)"
      kubectl delete pod detection-test-workload -n $ATK --wait=false >/dev/null 2>&1
      mode enforce; return 0
    fi
    sleep 1
  done
  fail "no detection in 2 min"; mode enforce; return 1
}

status() {
  rc XREVRANGE kubeheal.actions + - COUNT 10 | awk '
    /^[0-9]+-[0-9]+$/ {if (n != "") printf "  %-20s %-10s %s\n", n, d, o; n = d = o = k = ""; next}
    k == "" {k = $0; next} {if (k == "namespace") n = $0; if (k == "decision") d = $0; if (k == "outcome") o = $0; k = ""}
    END {if (n != "") printf "  %-20s %-10s %s\n", n, d, o}'
}

step() { echo; echo "${B}$1${N}"; read -rp "  press Enter to run (Ctrl+C to stop) " _; }

guided() {
  echo "${B}KubeHeal live demo${N}  (watch the dashboard: http://localhost:8080)"
  echo; echo "${B}Getting ready${N} (first time ~1-2 min)"; prepare || exit 1
  step "1/3  Ransomware attack: KubeHeal should freeze and kill it in under a second"; attack
  step "2/3  Bad deployment: KubeHeal should roll it back to the last good version"; break_app
  step "3/3  Kill switch: same attack in observe mode, nothing is killed"; observe_attack
  echo; echo "${B}Done.${N} Latest decisions:"; status
  echo; echo "  Run again: ./deploy/scripts/demo-control.sh      Clean up: ./deploy/scripts/demo-control.sh reset"
}

case "${1:-}" in
  "") guided ;;
  prepare) prepare ;;
  attack) attack ;;
  break) break_app ;;
  observe|enforce) mode "$1" ;;
  status) status ;;
  reset) kubectl delete ns $ATK $PAT --ignore-not-found --wait=false && ok "removed $ATK $PAT" ;;
  *) sed -n 2,7p "$0"; exit 1 ;;
esac
