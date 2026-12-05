"""
Simulated IIoT sensor publisher client.

Publishes synthetic industrial telemetry (temperature, pressure, or flow
rate) to a named MQTT topic at a configurable publication rate, using the
Paho-MQTT client library as specified in Chapter 4 (System Architecture).

Design reference: three sensor types with different temporal
characteristics (1 Hz, 5 Hz, 0.1 Hz) as described in the MQTT Testbed
Design section.

Usage:
    python sensors/publisher.py --topic sensors/reactor1/temperature \
        --sensor-type temperature --rate 1.0 --duration 1800

Run one instance per sensor topic. For the three-sensor testbed described
in the design, open three terminals (or use the provided run_testbed.sh
helper) with different --topic / --sensor-type / --rate values.
"""
import argparse
import json
import random
import time

import paho.mqtt.client as mqtt

# Baseline value, drift rate, and noise stddev per sensor type. These are
# illustrative industrial ranges; adjust to fit your chosen scenario.
SENSOR_PROFILES = {
    "temperature": {"base": 72.0, "unit": "C", "drift": 0.02, "noise": 0.4},
    "pressure": {"base": 4.2, "unit": "bar", "drift": 0.01, "noise": 0.08},
    "flow_rate": {"base": 15.0, "unit": "L/min", "drift": 0.03, "noise": 0.6},
}


class SensorSimulator:
    """Generates a slowly-drifting, noisy sensor value stream.

    This is the per-topic "normal" payload distribution that the anomaly
    detector will later learn a baseline for (see Feature Engineering
    Rationale, Chapter 3). Keeping generation logic separate from the
    MQTT transport makes it easy to unit test independently of a broker.
    """

    def __init__(self, sensor_type: str, seed: int | None = None):
        if sensor_type not in SENSOR_PROFILES:
            raise ValueError(f"Unknown sensor type: {sensor_type}")
        self.profile = SENSOR_PROFILES[sensor_type]
        self.value = self.profile["base"]
        self.rng = random.Random(seed)

    def next_value(self) -> float:
        drift = self.rng.uniform(-1, 1) * self.profile["drift"]
        noise = self.rng.gauss(0, self.profile["noise"])
        self.value += drift
        # Bound the slow drift so it stays in a plausible operating range.
        lo, hi = self.profile["base"] * 0.85, self.profile["base"] * 1.15
        self.value = max(lo, min(hi, self.value))
        return round(self.value + noise, 3)


def build_payload(seq: int, sensor_type: str, value: float) -> str:
    """Builds the MQTT payload. No schema is enforced by MQTT itself
    (Section 3.2), so this JSON structure is a project-level convention,
    not a protocol guarantee -- exactly the gap the IDS has to work
    around behaviourally rather than through payload validation."""
    return json.dumps(
        {
            "seq": seq,
            "sensor_type": sensor_type,
            "value": value,
            "unit": SENSOR_PROFILES[sensor_type]["unit"],
            "ts": round(time.time(), 3),
        }
    )


def run(broker_host: str, broker_port: int, topic: str, sensor_type: str,
        rate_hz: float, duration_s: float, qos: int, seed: int | None):
    client = mqtt.Client(client_id=f"publisher-{topic.replace('/', '_')}")
    client.connect(broker_host, broker_port, keepalive=60)
    client.loop_start()

    sim = SensorSimulator(sensor_type, seed=seed)
    interval = 1.0 / rate_hz
    end_time = time.time() + duration_s if duration_s > 0 else None
    seq = 0

    print(f"[publisher] topic={topic} type={sensor_type} rate={rate_hz}Hz "
          f"duration={'infinite' if duration_s <= 0 else duration_s}s")

    try:
        while end_time is None or time.time() < end_time:
            value = sim.next_value()
            payload = build_payload(seq, sensor_type, value)
            client.publish(topic, payload, qos=qos)
            seq += 1
            time.sleep(interval)
    except KeyboardInterrupt:
        print("[publisher] stopped by user")
    finally:
        client.loop_stop()
        client.disconnect()
        print(f"[publisher] {seq} messages published to {topic}")


def parse_args():
    parser = argparse.ArgumentParser(description="IIoT sensor publisher")
    parser.add_argument("--broker-host", default="127.0.0.1")
    parser.add_argument("--broker-port", type=int, default=1883)
    parser.add_argument("--topic", required=True,
                         help="e.g. sensors/reactor1/temperature")
    parser.add_argument("--sensor-type", required=True,
                         choices=list(SENSOR_PROFILES.keys()))
    parser.add_argument("--rate", type=float, required=True,
                         help="publication rate in Hz, e.g. 1.0, 5.0, 0.1")
    parser.add_argument("--duration", type=float, default=1800,
                         help="seconds to run, 0 or negative = run forever")
    parser.add_argument("--qos", type=int, default=1, choices=[0, 1, 2])
    parser.add_argument("--seed", type=int, default=None,
                         help="RNG seed for reproducible normal traffic")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(args.broker_host, args.broker_port, args.topic, args.sensor_type,
        args.rate, args.duration, args.qos, args.seed)
