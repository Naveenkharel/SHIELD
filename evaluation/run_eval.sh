#!/usr/bin/env bash
# Paired evaluation: every policy faces the SAME sequence of attack scenarios.
#
# Why: the simulator's random scenario sequence depends on the server process.
# One server + several policies  => each policy sees different scenarios.
# Fresh server per policy + same SHIELD_RUN => identical scenarios.
#
# Usage (run from ~/SHIELD/evaluation):
#   BIN=~/Documents/ns-3-dev/build/scratch/ns3-dev-tcp_bridge_server-optimized \
#   ./run_eval.sh ../agents/ckpt_v3/checkpoint_final.pt "0 1" 30 trained
#   ./run_eval.sh ../agents/ckpt_v3/checkpoint_final.pt "2"   30 icmp_heldout
#
# Args: <checkpoint> <flavors, quoted> <episodes> <tag>
# Optional env: SHIELD_RUN (default 1), PORT (default 9999), POLICIES
set -euo pipefail

CKPT="${1:?usage: run_eval.sh <ckpt> \"<flavors>\" <episodes> <tag>}"
FLAV="${2:?flavors, e.g. \"0 1\"}"
EPS="${3:?episodes}"
TAG="${4:?tag}"
BIN="${BIN:?set BIN to the ns3 tcp_bridge_server binary}"
RUN="${SHIELD_RUN:-1}"
PORT="${PORT:-9999}"
POLICIES="${POLICIES:-none ratelimit threshold random drop qmix}"

mkdir -p results

for P in $POLICIES; do
  LOG="results/${TAG}_${P}.server.log"
  echo "=== [$TAG] policy=$P  (fresh server, SHIELD_RUN=$RUN) ==="

  SHIELD_RUN="$RUN" "$BIN" --port "$PORT" > "$LOG" 2>&1 &
  SPID=$!

  for _ in $(seq 1 60); do
    grep -q "listening on port" "$LOG" 2>/dev/null && break
    sleep 0.25
  done
  # Without this check a server that failed to start (port still held by a
  # training server) goes unnoticed and eval.py talks to the OLD server:
  # scenarios are then not paired and SHIELD_RUN is ignored.
  if ! grep -q "listening on port" "$LOG" 2>/dev/null; then
    echo "!! server for policy $P did not start:" >&2
    cat "$LOG" >&2
    echo "!! is another server (e.g. training) still using port $PORT?" >&2
    kill "$SPID" 2>/dev/null || true
    exit 1
  fi

  # shellcheck disable=SC2086
  "${PYTHON:-python3}" eval.py --port "$PORT" --episodes "$EPS" --flavors $FLAV \
          --only "$P" --ckpt "$CKPT" --out "results/${TAG}_${P}.csv" \
      | grep -E "^(===|mean reward|action mix)"

  kill "$SPID" 2>/dev/null || true
  wait "$SPID" 2>/dev/null || true
  sleep 1
done

echo
echo "Sanity check - these must print nothing (identical scenario sequences):"
BASE="results/${TAG}_none.server.log"
for P in $POLICIES; do
  [ "$P" = "none" ] && continue
  diff <(grep '^\[Scenario\]' "$BASE") <(grep '^\[Scenario\]' "results/${TAG}_${P}.server.log") \
    > /dev/null && echo "  scenarios match: none vs $P" || echo "  !! scenarios DIFFER: none vs $P"
done
echo "Per-episode CSVs are in results/"