#!/bin/bash
# Starts the three-sensor testbed described in Chapter 4 (MQTT Testbed
# Design): three publishers at 1 Hz, 5 Hz, and 0.1 Hz, plus one
# monitoring subscriber. Run capture/packet_capture.py separately
# (in its own terminal, with sudo) BEFORE running this script, so the
# capture window covers the full run.
#
# Usage: ./run_testbed.sh [duration_seconds]
# Stop early with Ctrl+C (stops all background processes via the trap below).

DURATION="${1:-1800}"

cleanup() {
    echo ""
    echo "[run_testbed] stopping all sensors..."
    kill $(jobs -p) 2>/dev/null
}
trap cleanup EXIT

echo "[run_testbed] starting 3 publishers + 1 subscriber for ${DURATION}s"

python3 sensors/publisher.py --topic sensors/reactor1/temperature \
    --sensor-type temperature --rate 1.0 --duration "$DURATION" --seed 1 &

python3 sensors/publisher.py --topic sensors/reactor1/pressure \
    --sensor-type pressure --rate 5.0 --duration "$DURATION" --seed 2 &

python3 sensors/publisher.py --topic sensors/reactor1/flow_rate \
    --sensor-type flow_rate --rate 0.1 --duration "$DURATION" --seed 3 &

python3 sensors/subscriber.py --topics "sensors/#" &

wait
