import struct
from scapy.all import rdpcap, IP, TCP


def parse_s7_packet(data):

    if len(data) < 7:
        return None

    if data[0] != 0x03:
        return None

    tpkt_length = struct.unpack(">H", data[2:4])[0]

    if tpkt_length > len(data):
        return None

    cotp = data[4:tpkt_length]

    if len(cotp) < 7:
        return None

    cotp_length = cotp[0]
    cotp_end = 1 + cotp_length

    if cotp_end >= len(cotp):
        return None

    if cotp[1] != 0xF0:
        return None

    s7 = cotp[cotp_end:]

    if len(s7) < 10 or s7[0] != 0x32:
        return None

    if s7[1] != 0x01:
        return None

    param_length = struct.unpack(">H", s7[6:8])[0]

    params = s7[10:10 + param_length]

    if not params:
        return None

    function = params[0]

    function_names = {
        0x04: "READ",
        0x05: "WRITE",
        0xF0: "SETUP"
    }

    result = {
        "function": function_names.get(function, "UNKNOWN"),
        "function_code": function,
        "items": []
    }

    if function in (0x04, 0x05) and len(params) >= 2:

        count = params[1]
        offset = 2

        for _ in range(count):

            if offset + 12 > len(params):
                break

            item = params[offset:offset + 12]
            offset += 12

            if item[0] != 0x12 or item[1] != 0x0A:
                continue

            transport_size = item[3]

            length = struct.unpack(">H", item[4:6])[0]
            db_number = struct.unpack(">H", item[6:8])[0]

            area_code = item[8]

            bit_address = (
                (item[9] << 16) |
                (item[10] << 8) |
                item[11]
            )

            areas = {
                0x81: "I",
                0x82: "Q",
                0x83: "M",
                0x84: "DB"
            }

            result["items"].append({
                "area": areas.get(area_code, "UNKNOWN"),
                "db": db_number if area_code == 0x84 else None,
                "byte_address": bit_address // 8,
                "bit_address": bit_address % 8,
                "requested_length": length,
                "transport_size": transport_size
            })

    return result


def parse_pcap(filename):

    packets = rdpcap(filename)

    requests = []

    for packet in packets:

        if IP not in packet or TCP not in packet:
            continue

        tcp = packet[TCP]

        if tcp.dport != 102 and tcp.sport != 102:
            continue

        payload = bytes(tcp.payload)

        parsed = parse_s7_packet(payload)

        if parsed:

            parsed["timestamp"] = float(packet.time)
            parsed["src_ip"] = packet[IP].src
            parsed["dst_ip"] = packet[IP].dst

            requests.append(parsed)

    return sorted(requests, key=lambda x: x["timestamp"])