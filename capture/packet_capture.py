"""
Scapy-based MQTT packet capture.

Captures all traffic on the MQTT broker port to a timestamped pcap file
for offline feature extraction and dataset construction, as described in
Chapter 4 (MQTT Testbed Design -> "packet capture module").

This must be run with sufficient privileges to open a raw socket
(typically root/sudo on Linux, or with CAP_NET_RAW capability granted to
the Python interpreter). Run it in its own terminal, start it BEFORE the
publishers/attacker for a given experimental condition, and stop it with
Ctrl+C once that condition's capture window has elapsed.

Usage:
    sudo python3 capture/packet_capture.py --condition normal --duration 1800
    sudo python3 capture/packet_capture.py --condition replay --duration 1800
    sudo python3 capture/packet_capture.py --condition fdi --duration 1800
    sudo python3 capture/packet_capture.py --condition combined --duration 1800

Output: data/pcap/<condition>_<timestamp>.pcap
"""
import argparse
import os
import time

from scapy.all import sniff, wrpcap

DEFAULT_IFACE = "lo"  # loopback, since the testbed runs on one machine
BROKER_PORT = 1883


def capture(condition: str, duration: int, iface: str, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(out_dir, f"{condition}_{timestamp}.pcap")

    print(f"[capture] condition={condition} iface={iface} "
          f"duration={duration}s -> {out_path}")
    print("[capture] press Ctrl+C to stop early")

    bpf_filter = f"tcp port {BROKER_PORT}"
    try:
        packets = sniff(iface=iface, filter=bpf_filter, timeout=duration)
    except KeyboardInterrupt:
        print("[capture] stopped early by user")
        packets = []

    if len(packets) == 0:
        print("[capture] WARNING: no packets captured. Check that the "
              "broker/publishers are running and that --iface is correct "
              "(use 'ip link' to list interfaces; loopback traffic on "
              "some systems appears on 'lo0' rather than 'lo').")
    else:
        wrpcap(out_path, packets)
        print(f"[capture] wrote {len(packets)} packets to {out_path}")

    return out_path


def parse_args():
    parser = argparse.ArgumentParser(description="MQTT traffic capture")
    parser.add_argument("--condition", required=True,
                         choices=["normal", "replay", "fdi", "combined"],
                         help="experimental condition label, per Dataset Design")
    parser.add_argument("--duration", type=int, default=1800,
                         help="capture window in seconds (design minimum: 1800)")
    parser.add_argument("--iface", default=DEFAULT_IFACE)
    parser.add_argument("--out-dir", default="data/pcap")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    capture(args.condition, args.duration, args.iface, args.out_dir)
