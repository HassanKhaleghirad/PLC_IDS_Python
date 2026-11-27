
from dataclasses import dataclass
from typing import Optional


AREA_NAMES = {
    0x81: "INPUTS",
    0x82: "OUTPUTS",
    0x83: "FLAGS",
    0x84: "DB",
    0x85: "INSTANCE_DB",
    0x86: "LOCAL",
    0x1C: "COUNTERS",
    0x1D: "TIMERS",
}

FUNCTION_NAMES = {
    0x04: "READ_VAR",
    0x05: "WRITE_VAR",
    0xF0: "SETUP_COMMUNICATION",
}


@dataclass
class ParseResult:
    event_type: str
    rosctr: int
    pdu_reference: int
    function: str
    db_number: Optional[int] = None
    area: Optional[str] = None
    address: Optional[int] = None
    bit_offset: Optional[int] = None
    item_count: Optional[int] = None
    parse_status: str = "OK"
    raw_hex: Optional[str] = None


def split_tpkt(buffer: bytes):
    """
    Extract complete TPKT packets from a TCP stream.
    Returns (packets, remaining_buffer).
    """
    packets = []
    offset = 0

    while len(buffer) - offset >= 4:
        if buffer[offset] != 0x03 or buffer[offset + 1] != 0x00:
            # Resynchronize on TPKT header.
            next_pos = buffer.find(b"\x03\x00", offset + 1)
            if next_pos < 0:
                return packets, buffer[-3:]
            offset = next_pos
            continue

        packet_length = int.from_bytes(
            buffer[offset + 2:offset + 4], "big"
        )

        if packet_length < 7 or packet_length > 65535:
            offset += 1
            continue

        if len(buffer) - offset < packet_length:
            break

        packets.append(buffer[offset:offset + packet_length])
        offset += packet_length

    return packets, buffer[offset:]


def extract_cotp_payload(tpkt: bytes):
    """
    Extract COTP Data TPDU payload.
    Returns None for non-data COTP packets.
    """
    if len(tpkt) < 7:
        return None

    if tpkt[0:2] != b"\x03\x00":
        return None

    cotp_start = 4
    cotp_length = tpkt[cotp_start]

    if len(tpkt) < cotp_start + 1 + cotp_length:
        return None

    if cotp_length < 2:
        return None

    pdu_type = tpkt[cotp_start + 1] & 0xF0

    # COTP Data TPDU = 0xF0
    if pdu_type != 0xF0:
        return None

    payload_start = cotp_start + 1 + cotp_length

    return tpkt[payload_start:]


def parse_s7_packet(payload: bytes):
    """
    Parse one complete S7comm PDU.
    """
    if len(payload) < 10:
        return None

    if payload[0] != 0x32:
        return None

    rosctr = payload[1]
    pdu_reference = int.from_bytes(payload[4:6], "big")
    parameter_length = int.from_bytes(payload[6:8], "big")
    data_length = int.from_bytes(payload[8:10], "big")

    header_length = 12 if rosctr == 0x03 else 10

    if len(payload) < header_length:
        return None

    parameter_start = header_length
    parameter_end = parameter_start + parameter_length

    if parameter_end > len(payload):
        return None

    parameters = payload[parameter_start:parameter_end]

    function_code = None
    item_count = None

    if len(parameters) >= 1:
        function_code = parameters[0]

    if len(parameters) >= 2:
        item_count = parameters[1]

    function = FUNCTION_NAMES.get(
        function_code,
        f"UNKNOWN_0x{function_code:02X}"
        if function_code is not None else "UNKNOWN"
    )

    event_type = {
        0x01: "S7_JOB",
        0x02: "S7_ACK",
        0x03: "S7_ACK_DATA",
        0x07: "S7_USERDATA",
    }.get(rosctr, f"S7_ROSCTR_{rosctr:02X}")

    result = ParseResult(
        event_type=event_type,
        rosctr=rosctr,
        pdu_reference=pdu_reference,
        function=function,
        item_count=item_count,
        raw_hex=payload.hex()
    )

    # Read Var / Write Var request parameter format:
    # Function (1 byte), Item count (1 byte), Item specifications.
    if function_code in (0x04, 0x05) and rosctr == 0x01:
        result.event_type = (
            "S7_READ_VAR_REQUEST"
            if function_code == 0x04
            else "S7_WRITE_VAR_REQUEST"
        )

        if item_count and len(parameters) >= 2 + 12:
            item = parameters[2:]

            # Variable specification:
            # 12 0A 10 <transport> <length:2> <DB:2>
            # <area:1> <address:3>
            if (
                len(item) >= 12
                and item[0] == 0x12
                and item[1] == 0x0A
                and item[2] == 0x10
            ):
                db_number = int.from_bytes(item[6:8], "big")
                area_code = item[8]
                bit_address = int.from_bytes(item[9:12], "big")

                result.db_number = (
                    db_number if area_code in (0x84, 0x85) else None
                )
                result.area = AREA_NAMES.get(
                    area_code, f"UNKNOWN_0x{area_code:02X}"
                )
                result.address = bit_address // 8
                result.bit_offset = bit_address % 8

            else:
                result.parse_status = "UNSUPPORTED_VARIABLE_SPEC"
    elif function_code in (0x04, 0x05) and rosctr == 0x03:
        result.event_type = (
            "S7_READ_VAR_RESPONSE"
            if function_code == 0x04
            else "S7_WRITE_VAR_RESPONSE"
        )
    elif function_code == 0xF0:
        result.event_type = "S7_SETUP_COMMUNICATION"

    # ACK_DATA may contain return codes in the data section.
    result.data_length = data_length if hasattr(result, "data_length") else None

    return result


def parse_tpkt(tpkt: bytes):
    """
    Parse TPKT -> COTP -> S7comm.
    """
    cotp_payload = extract_cotp_payload(tpkt)

    if cotp_payload is None:
        return None

    return parse_s7_packet(cotp_payload)


def parse_tpkt_stream(buffer: bytes):
    """
    Convenience function for complete TPKT packets.
    """
    packets, remaining = split_tpkt(buffer)

    results = []

    for packet in packets:
        result = parse_tpkt(packet)

        if result is not None:
            results.append(result)

    return results, remaining
