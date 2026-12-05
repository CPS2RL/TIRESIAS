#!/usr/bin/env bash
set -euo pipefail

PHASE="${1:-}"
case "$PHASE" in
    PASE|COMMISSIONING|CASE) ;;
    *)
        echo "Usage: $0 {PASE|COMMISSIONING|CASE}" >&2
        exit 1
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export MATTERDIFF_HOME="$SCRIPT_DIR"
LEARNER_DIR="$SCRIPT_DIR/learner"
JAR_PATH="$LEARNER_DIR/target/matterdiff-learner-1.0-SNAPSHOT.jar"
PHASE_LC="$(echo "$PHASE" | tr '[:upper:]' '[:lower:]')"
DOT_FILE="$SCRIPT_DIR/fsm/${PHASE_LC}_fsm.dot"

LOG_DIR="$SCRIPT_DIR/logs"
mkdir -p "$LOG_DIR"
export MATTERDIFF_LOG_FILE="$LOG_DIR/${PHASE_LC}.log"
LOG_FILE="$MATTERDIFF_LOG_FILE"
: > "$LOG_FILE"

cleanup() {
    if [[ -n "${SUL_PID:-}" ]] && kill -0 "$SUL_PID" 2>/dev/null; then
        echo "Stopping SUL server (pid $SUL_PID)..."
        kill "$SUL_PID" 2>/dev/null || true
        wait "$SUL_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo "=== 1/4: Building learner jar (skips if up to date) ==="
( cd "$LEARNER_DIR" && mvn -q package )

echo "=== 2/4: Starting unified SUL server (PHASE=$PHASE) ==="
echo "Log: $LOG_FILE"
( cd "$SCRIPT_DIR" && PHASE="$PHASE" python3 sul_server.py ) >> "$LOG_FILE" 2>&1 &
SUL_PID=$!
echo "SUL server pid: $SUL_PID"

echo "=== 3/4: Waiting for SUL server to be ready ==="
SUL_READY=0
for i in $(seq 1 300); do
    if grep -q "listening on" "$LOG_FILE" 2>/dev/null; then
        echo "SUL server ready."
        SUL_READY=1
        break
    fi
    if ! kill -0 "$SUL_PID" 2>/dev/null; then
        echo "SUL server exited early -- see $LOG_FILE"
        tail -40 "$LOG_FILE"
        exit 1
    fi
    sleep 1
done
if [[ "$SUL_READY" -ne 1 ]]; then
    echo "SUL server never became ready after 300s -- NOT starting the learner."
    echo "Most likely the device is unreachable or refusing to open a commissioning"
    echo "window. Check for 'open-window refused' / 'WindowStatus=None' below:"
    grep -E "open-window refused|WindowStatus|device NOT ready" "$LOG_FILE" | tail -10
    exit 1
fi

echo "=== 4/4: Running guided Wp-method learner (phase=$PHASE) ==="
java -jar "$JAR_PATH" "$PHASE" 2>&1 | tee -a "$LOG_FILE"

echo ""
echo "=== MQ / EQ breakdown ===" | tee -a "$LOG_FILE"
{
    echo "Queries (MISS = reached the device, HIT = answered from cache):"
    grep -oE '^\[(MQ|EQ)\]\[(HIT|MISS)' "$LOG_FILE" 2>/dev/null \
        | sed 's/^\[//; s/\]\[/ /' | sort | uniq -c | sed 's/^/  /' || echo "  (none)"
    echo "Learner totals:"
    grep -E '^(States|Hits|Misses|Capped|Queries|Time) ' "$LOG_FILE" 2>/dev/null | sed 's/^/  /' || true
} | tee -a "$LOG_FILE"

echo ""
echo "=== Done ==="
echo "Log: $LOG_FILE"
if [[ -f "$DOT_FILE" ]]; then
    echo "Learned FSM: $DOT_FILE"
else
    echo "NOTE: expected DOT file not found at $DOT_FILE -- check learner output above (path may differ, see MatterLearner.java's output dir logic)."
fi
