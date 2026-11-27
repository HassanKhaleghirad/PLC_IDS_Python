from datetime import datetime, timezone

ROSCTR_NAMES = {
    1: "JOB",
    2: "ACK",
    3: "ACK_DATA",
    7: "USERDATA"
}

FUNCTION_NAMES = {
    0x04: "READ_VAR",
    0x05: "WRITE_VAR",
    0xF0: "SETUP_COMMUNICATION"
}

AREA_NAMES = {
    0x81: "INPUTS",
    0x82: "OUTPUTS",
    0x83: "FLAGS",
    0x84: "DB",
    0x85: "INSTANCE_DB",
    0x86: "LOCAL",
    0x1C: "COUNTERS",
    0x1D: "TIMERS"
}

def _first(value):
    if value is None:
        return None
    if isinstance(value, list):
        return value[0] if value else None
    value = str(value).strip()
    if not value:
        return None
    # TShark occurrence=a can return comma-separated values.
    return value.split(",")[0].strip()

def _int(value):
    value = _first(value)
    if value is None:
        return None
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

def parse_tshark_row(row, cfg):
    """
    Convert one TShark -T fields row into a normalized S7comm event.
    TShark performs TCP stream reassembly and S7comm dissection.
    """
    rosctr = _int(row.get("s7comm.header.rosctr"))
    pduref = _int(row.get("s7comm.header.pduref"))
    func = _int(row.get("s7comm.param.func"))
    db_number = _int(row.get("s7comm.param.item.db"))
    area = _int(row.get("s7comm.param.item.area"))
    address = _int(row.get("s7comm.param.item.address"))
    return_code = _int(row.get("s7comm.data.returncode"))

    src = _first(row.get("ip.src")) or _first(row.get("ipv6.src")) or ""
    dst = _first(row.get("ip.dst")) or _first(row.get("ipv6.dst")) or ""
    src_port = _int(row.get("tcp.srcport"))
    dst_port = _int(row.get("tcp.dstport"))
    frame_no = _int(row.get("frame.number"))
    stream_id = _int(row.get("tcp.stream"))
    epoch = _first(row.get("frame.time_epoch"))

    if src == cfg["reader_ip"]:
        direction = "READER_TO_PLC"
    elif src == cfg["plc_ip"]:
        direction = "PLC_TO_READER"
    else:
        direction = "OTHER"

    if rosctr == 1:
        message_kind = "REQUEST"
    elif rosctr in (2, 3):
        message_kind = "RESPONSE"
    elif rosctr == 7:
        message_kind = "USERDATA"
    else:
        message_kind = "S7_MESSAGE"

    function_name = FUNCTION_NAMES.get(func, f"FUNCTION_0x{func:02X}" if func is not None else "UNKNOWN")
    if func == 0x04:
        event_type = "S7_READ"
    elif func == 0x05:
        event_type = "S7_WRITE"
    elif rosctr in (2, 3):
        event_type = "S7_RESPONSE"
    else:
        event_type = "S7_MESSAGE"

    timestamp = None
    if epoch:
        try:
            timestamp = datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat()
        except ValueError:
            pass

    event = {
        "event_type": event_type,
        "message_kind": message_kind,
        "device": cfg["device"],
        "plc_ip": cfg["plc_ip"],
        "reader_ip": cfg["reader_ip"],
        "src_ip": src,
        "dst_ip": dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": "S7comm",
        "rosctr": rosctr,
        "rosctr_name": ROSCTR_NAMES.get(rosctr, "UNKNOWN"),
        "pdu_reference": pduref,
        "function_code": func,
        "function": function_name,
        "db_number": db_number,
        "area_code": area,
        "area": AREA_NAMES.get(area, f"AREA_0x{area:02X}" if area is not None else None),
        "address": address,
        "return_code": return_code,
        "tcp_stream": stream_id,
        "frame_number": frame_no,
        "severity": "INFO",
        "message": f"{message_kind} {function_name}",
        "event_timestamp": timestamp
    }
    return event
