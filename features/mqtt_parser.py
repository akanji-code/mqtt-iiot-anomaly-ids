"""
Minimal MQTT v3.1.1 PUBLISH packet parser.

Scapy has no built-in MQTT layer, so this module decodes MQTT control
packets directly from a reassembled TCP byte stream, per the OASIS MQTT
specification's fixed header format (Chapter 3, Section 3.2). Only the
fields needed for feature extraction are parsed: topic name, packet
identifier (QoS 1/2 only), and payload bytes. Non-PUBLISH control packets
(CONNECT, SUBSCRIBE, PINGREQ, etc.) are skipped but still consumed
correctly so the stream offset stays aligned.
"""
from dataclasses import dataclass


@dataclass
class MQTTPublish:
    topic: str
    packet_id: int | None
    qos: int
    payload: bytes


def _decode_remaining_length(buf: bytes, start: int):
    """Decodes the MQTT variable-length 'Remaining Length' field.
    Returns (remaining_length, number_of_bytes_used) or (None, None) if
    the buffer doesn't yet contain the full field."""
    multiplier = 1
    value = 0
    i = start
    for _ in range(4):  # spec: max 4 bytes
        if i >= len(buf):
            return None, None
        byte = buf[i]
        value += (byte & 0x7F) * multiplier
        i += 1
        if not (byte & 0x80):
            return value, i - start
        multiplier *= 128
    return None, None  # malformed: more than 4 continuation bytes


def parse_stream(buf: bytes) -> list[MQTTPublish]:
    """Parses as many complete MQTT control packets as are available in
    buf, returning the PUBLISH packets found. Incomplete trailing bytes
    (a packet split across TCP segments) are silently ignored -- for the
    testbed's small JSON payloads this is rare, and any lost packets show
    up simply as a slightly smaller sample, not a correctness bug."""
    results = []
    offset = 0
    n = len(buf)

    while offset < n:
        if offset + 1 >= n:
            break  # not enough bytes even for a minimal fixed header
        first_byte = buf[offset]
        packet_type = (first_byte >> 4) & 0x0F
        qos = (first_byte >> 1) & 0x03

        remaining_length, rl_bytes = _decode_remaining_length(buf, offset + 1)
        if remaining_length is None:
            break  # incomplete header, stop here

        header_len = 1 + rl_bytes
        packet_total_len = header_len + remaining_length
        if offset + packet_total_len > n:
            break  # incomplete packet body, stop here

        body_start = offset + header_len
        body_end = offset + packet_total_len

        if packet_type == 3:  # PUBLISH
            pub = _parse_publish_body(buf, body_start, body_end, qos)
            if pub is not None:
                results.append(pub)
        # else: CONNECT(1), CONNACK(2), PUBACK(4), SUBSCRIBE(8), etc. --
        # not needed for feature extraction, just skip.

        offset += packet_total_len

    return results


def _parse_publish_body(buf: bytes, start: int, end: int, qos: int):
    if start + 2 > end:
        return None
    topic_len = int.from_bytes(buf[start:start + 2], "big")
    topic_start = start + 2
    topic_end = topic_start + topic_len
    if topic_end > end:
        return None
    try:
        topic = buf[topic_start:topic_end].decode("utf-8")
    except UnicodeDecodeError:
        return None

    cursor = topic_end
    packet_id = None
    if qos > 0:
        if cursor + 2 > end:
            return None
        packet_id = int.from_bytes(buf[cursor:cursor + 2], "big")
        cursor += 2

    payload = buf[cursor:end]
    return MQTTPublish(topic=topic, packet_id=packet_id, qos=qos, payload=payload)


if __name__ == "__main__":
    # Self-test: hand-construct a QoS-1 PUBLISH packet and confirm it
    # round-trips correctly. Run with: python features/mqtt_parser.py
    topic = "sensors/reactor1/temperature"
    topic_bytes = topic.encode("utf-8")
    packet_id = 42
    payload = b'{"seq": 7, "value": 72.3}'

    variable_header = (
        len(topic_bytes).to_bytes(2, "big") + topic_bytes
        + packet_id.to_bytes(2, "big")
    )
    body = variable_header + payload
    first_byte = (3 << 4) | (1 << 1)  # PUBLISH, QoS 1
    remaining_length = len(body)
    packet = bytes([first_byte, remaining_length]) + body

    parsed = parse_stream(packet)
    assert len(parsed) == 1, f"expected 1 packet, got {len(parsed)}"
    p = parsed[0]
    assert p.topic == topic, p.topic
    assert p.packet_id == packet_id, p.packet_id
    assert p.qos == 1, p.qos
    assert p.payload == payload, p.payload
    print("mqtt_parser self-test passed:", p)
