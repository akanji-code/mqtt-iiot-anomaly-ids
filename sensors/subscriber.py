"""
Monitoring/SCADA-interface subscriber client.

Subscribes to all sensor topics and logs received messages. This plays
the role of the legitimate downstream consumer described in the threat
model (Chapter 3): the party whose view of the process state is what
replay and FDI attacks aim to corrupt.

Usage:
    python sensors/subscriber.py --topics "sensors/#"
"""
import argparse
import json
import time
import uuid

import paho.mqtt.client as mqtt


def on_connect(client, userdata, flags, rc):
    print(f"[subscriber] connected (rc={rc}), subscribing to {userdata['topics']}")
    for t in userdata["topics"]:
        client.subscribe(t, qos=1)


def on_message(client, userdata, msg):
    try:
        payload = json.loads(msg.payload.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload = {"raw": msg.payload}
    ts = time.strftime("%H:%M:%S")
    userdata["count"] += 1
    print(f"[{ts}] #{userdata['count']:>6} {msg.topic} qos={msg.qos} -> {payload}")


def run(broker_host: str, broker_port: int, topics: list[str]):
    userdata = {"topics": topics, "count": 0}
    # A random suffix prevents two accidentally-simultaneous copies of this
    # script from fighting over the same client ID: MQTT brokers disconnect
    # any existing client when a new one connects with the same ID, which
    # otherwise causes an endless reconnect/evict loop between the two.
    client_id = f"scada-subscriber-{uuid.uuid4().hex[:8]}"
    client = mqtt.Client(client_id=client_id, userdata=userdata)
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(broker_host, broker_port, keepalive=60)
    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print(f"\n[subscriber] stopped. total messages received: {userdata['count']}")


def parse_args():
    parser = argparse.ArgumentParser(description="Monitoring subscriber")
    parser.add_argument("--broker-host", default="127.0.0.1")
    parser.add_argument("--broker-port", type=int, default=1883)
    parser.add_argument("--topics", nargs="+", default=["sensors/#"])
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(args.broker_host, args.broker_port, args.topics)
