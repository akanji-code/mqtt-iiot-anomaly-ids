"""
Feature extraction pipeline (T5: Feature Engineering and Preprocessing).

Reads a pcap file captured by capture/packet_capture.py, reassembles each
TCP flow, parses out MQTT PUBLISH packets, groups them per topic, and
computes the three feature categories from Chapter 3 (Feature Engineering
Rationale) over a sliding time window:

  * Temporal features: inter-arrival time (IAT) mean/variance/min/max/p95
  * Identifier sequence features: Packet Identifier repetition and
    monotonicity-violation counts (QoS 1/2 traffic only)
  * Payload distribution features: mean/std/min/max of the numeric sensor
    value per window

The output is a labelled feature matrix CSV, one row per (topic, window).
The label is taken from the pcap filename's condition prefix, matching
the four experimental conditions in Chapter 4 (Dataset Design):
normal / replay / fdi / combined.

Usage:
    python features/extract_features.py --pcap data/pcap/normal_20260722_101500.pcap \
        --window-seconds 30 --out data/features/normal_features.csv
"""
import argparse
import json
import os
import statistics as stats
from collections import defaultdict

from scapy.all import rdpcap, TCP, IP

from mqtt_parser import parse_stream

BROKER_PORT = 1883


def _flow_key(pkt):
    ip = pkt[IP]
    tcp = pkt[TCP]
    # Directional flow key: each direction of a TCP connection has its own
    # independent sequence-number space. Merging both directions into one
    # sorted byte stream (an earlier version of this function did that)
    # corrupts MQTT frame boundaries, since bytes from the reverse
    # direction (e.g. PUBACK responses) get spliced into the middle of
    # the forward PUBLISH stream. Keeping directions separate is required
    # for correct reassembly.
    return (ip.src, tcp.sport, ip.dst, tcp.dport)


def load_publishes_from_pcap(pcap_path: str):
    """Reassembles each TCP flow (ordered by sequence number) and parses
    out MQTT PUBLISH packets, returning a list of
    (arrival_time, topic, packet_id, qos, numeric_value) tuples."""
    packets = rdpcap(pcap_path)
    flows = defaultdict(list)  # flow_key -> list of (seq, time, payload_bytes)

    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue
        tcp = pkt[TCP]
        if tcp.sport != BROKER_PORT and tcp.dport != BROKER_PORT:
            continue
        payload = bytes(tcp.payload)
        if not payload:
            continue
        flows[_flow_key(pkt)].append((tcp.seq, float(pkt.time), payload))

    # Linux loopback capture is known to record each packet twice (once on
    # the sending socket, once on the receiving socket), producing an
    # identical (seq, payload) pair back-to-back within a flow. Drop the
    # second copy so it isn't double-counted as two separate messages.
    for key, segments in flows.items():
        segments.sort(key=lambda s: s[0])
        deduped = []
        seen_seqs = set()
        for seq, t, payload in segments:
            if seq in seen_seqs:
                continue
            seen_seqs.add(seq)
            deduped.append((seq, t, payload))
        flows[key] = deduped


    results = []
    for key, segments in flows.items():
        segments.sort(key=lambda s: s[0])  # order by TCP sequence number
        stream_bytes = b"".join(seg[2] for seg in segments)
        # Approximate each parsed packet's arrival time as the time of the
        # first TCP segment in this flow that contributed to it. For the
        # small single-segment JSON payloads used in this testbed, each
        # MQTT packet normally fits in one TCP segment, so this is exact
        # in the common case.
        publishes = parse_stream(stream_bytes)
        seg_time_by_offset = _build_offset_time_map(segments)
        offset_cursor = 0
        for pub in publishes:
            # Re-walk the stream to find each publish's start offset.
            # (parse_stream doesn't return offsets, so we recompute them
            # here with a second lightweight pass for clarity.)
            pass
        # Simpler and robust: re-parse with offset tracking directly.
        results.extend(_parse_with_offsets(stream_bytes, seg_time_by_offset))

    return results


def _build_offset_time_map(segments):
    """Builds a sorted list of (start_offset, arrival_time) for each TCP
    segment in a flow, so a byte offset in the reassembled stream can be
    mapped back to an approximate capture timestamp."""
    offset_time = []
    cursor = 0
    for seq, t, payload in segments:
        offset_time.append((cursor, t))
        cursor += len(payload)
    return offset_time


def _time_for_offset(offset_time_map, offset):
    t = offset_time_map[0][1]
    for start_offset, ts in offset_time_map:
        if start_offset <= offset:
            t = ts
        else:
            break
    return t


def _parse_with_offsets(buf: bytes, offset_time_map):
    """Same parsing logic as mqtt_parser.parse_stream, but yields
    (arrival_time, topic, packet_id, qos, value) tuples with an
    approximate timestamp per packet, and extracts the numeric 'value'
    field from the JSON payload used by sensors/publisher.py."""
    from mqtt_parser import _decode_remaining_length, _parse_publish_body

    out = []
    offset = 0
    n = len(buf)
    while offset < n:
        if offset + 1 >= n:
            break
        first_byte = buf[offset]
        packet_type = (first_byte >> 4) & 0x0F
        qos = (first_byte >> 1) & 0x03
        remaining_length, rl_bytes = _decode_remaining_length(buf, offset + 1)
        if remaining_length is None:
            break
        header_len = 1 + rl_bytes
        packet_total_len = header_len + remaining_length
        if offset + packet_total_len > n:
            break
        body_start = offset + header_len
        body_end = offset + packet_total_len

        if packet_type == 3:
            pub = _parse_publish_body(buf, body_start, body_end, qos)
            if pub is not None:
                value = None
                try:
                    decoded = json.loads(pub.payload.decode("utf-8"))
                    value = float(decoded.get("value"))
                except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
                    pass
                t = _time_for_offset(offset_time_map, offset)
                out.append((t, pub.topic, pub.packet_id, pub.qos, value))

        offset += packet_total_len

    return out


def compute_window_features(records, window_seconds: float):
    """records: list of (time, topic, packet_id, qos, value).
    Returns a list of dicts, one per (topic, window)."""
    by_topic = defaultdict(list)
    for rec in records:
        by_topic[rec[1]].append(rec)

    rows = []
    for topic, recs in by_topic.items():
        recs.sort(key=lambda r: r[0])
        if not recs:
            continue
        start_time = recs[0][0]
        end_time = recs[-1][0]
        window_start = start_time

        while window_start <= end_time:
            window_end = window_start + window_seconds
            window_recs = [r for r in recs if window_start <= r[0] < window_end]
            if len(window_recs) >= 2:
                rows.append(_summarise_window(topic, window_start, window_end, window_recs))
            window_start = window_end

    return rows


def _summarise_window(topic, window_start, window_end, recs):
    times = [r[0] for r in recs]
    pids = [r[2] for r in recs if r[2] is not None]
    values = [r[4] for r in recs if r[4] is not None]

    iats = [t2 - t1 for t1, t2 in zip(times, times[1:])]
    iat_mean = stats.fmean(iats) if iats else 0.0
    iat_var = stats.pvariance(iats) if len(iats) > 1 else 0.0
    iat_min = min(iats) if iats else 0.0
    iat_max = max(iats) if iats else 0.0
    iat_p95 = sorted(iats)[int(0.95 * (len(iats) - 1))] if iats else 0.0

    pid_repeat_count = max(0, len(pids) - len(set(pids)))
    monotonic_violations = sum(
        1 for a, b in zip(pids, pids[1:]) if b <= a and not (a > 60000 and b < 5000)
    )  # tolerate the 16-bit PID wraparound near 65535 -> 0

    payload_mean = stats.fmean(values) if values else 0.0
    payload_std = stats.pstdev(values) if len(values) > 1 else 0.0
    payload_min = min(values) if values else 0.0
    payload_max = max(values) if values else 0.0

    return {
        "topic": topic,
        "window_start": round(window_start, 3),
        "window_end": round(window_end, 3),
        "n_messages": len(recs),
        "iat_mean": round(iat_mean, 4),
        "iat_var": round(iat_var, 4),
        "iat_min": round(iat_min, 4),
        "iat_max": round(iat_max, 4),
        "iat_p95": round(iat_p95, 4),
        "pid_repeat_count": pid_repeat_count,
        "pid_monotonic_violations": monotonic_violations,
        "payload_mean": round(payload_mean, 4),
        "payload_std": round(payload_std, 4),
        "payload_min": round(payload_min, 4),
        "payload_max": round(payload_max, 4),
    }


def infer_label(pcap_path: str) -> str:
    basename = os.path.basename(pcap_path).lower()
    for label in ("normal", "replay", "fdi", "combined"):
        if basename.startswith(label):
            return label
    return "unknown"


def run(pcap_path: str, window_seconds: float, out_path: str):
    print(f"[features] loading {pcap_path}")
    records = load_publishes_from_pcap(pcap_path)
    print(f"[features] parsed {len(records)} PUBLISH packets")

    rows = compute_window_features(records, window_seconds)
    label = infer_label(pcap_path)
    for row in rows:
        row["label"] = label
        row["source_file"] = os.path.basename(pcap_path)

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    import pandas as pd
    df = pd.DataFrame(rows)
    df.to_csv(out_path, index=False)
    print(f"[features] wrote {len(df)} rows to {out_path}")
    return df


def parse_args():
    parser = argparse.ArgumentParser(description="MQTT feature extraction")
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--window-seconds", type=float, default=30.0)
    parser.add_argument("--out", required=True)
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(args.pcap, args.window_seconds, args.out)
