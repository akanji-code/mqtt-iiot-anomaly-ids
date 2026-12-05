#!/bin/bash
# Starts ONLY the three sensor publishers (no subscriber), for use during
# actual dataset-generation captures.
#
# Why no subscriber here: the broker forwards each publisher's message
# to every subscriber as a SEPARATE MQTT PUBLISH packet, with its own
# independent packet-identifier sequence assigned by the broker for that
# subscriber's session. Capturing both the publisher->broker traffic and
# the broker->subscriber traffic and treating it as one sequence per
# topic corrupts the temporal and identifier-sequence features: the two
# independent PID sequences get interleaved and look like heavy replay
# activity even in the "normal" condition. Since the dataset only needs
# the publisher->broker traffic, run without a subscriber during capture.
#
# Use run_testbed.sh (with the subscriber) only for manual, interactive
# debugging where you want to see messages logged live -- not for actual
# capture runs feeding features/extract_features.py.
#
# Usage: ./run_sensors_only.sh [duration_seconds]

DURATION="${1:-1800}"

cleanup() {
    echo ""
    echo "[run_sensors_only] stopping all sensors..."
    kill $(jobs -p) 2>/dev/null
}
trap cleanup EXIT

echo "[run_sensors_only] starting 3 publishers (no subscriber) for ${DURATION}s"

python3 sensors/publisher.py --topic sensors/reactor1/temperature \
    --sensor-type temperature --rate 1.0 --duration "$DURATION" --seed 1 &

python3 sensors/publisher.py --topic sensors/reactor1/pressure \
    --sensor-type pressure --rate 5.0 --duration "$DURATION" --seed 2 &

python3 sensors/publisher.py --topic sensors/reactor1/flow_rate \
    --sensor-type flow_rate --rate 0.1 --duration "$DURATION" --seed 3 &

wait
