import argparse
import json
import time
import os
import threading
import requests

from collections import defaultdict
from datetime import datetime, timezone

from scapy.all import (
    IP, TCP, Raw, sniff, PcapReader, conf
)

# -----------------------------------
# CONFIGURATION
# -----------------------------------

with open("config.json", encoding="utf-8") as f:
    CFG = json.load(f)

PLC_IP = CFG["plc_ip"]
READER_IP = CFG["reader_ip"]

PORT = CFG["tcp_port"]

BASELINE = CFG["baseline"]
POLICY = CFG["policy"]
SPLUNK = CFG["splunk"]

os.makedirs("output", exist_ok=True)

PACKET_COUNT = 0
REQUEST_COUNT = 0
EVENT_COUNT = 0

LOCK = threading.Lock()


# -----------------------------------
# SPLUNK HEC
# -----------------------------------

def send_to_splunk(event):

    if not SPLUNK["enabled"]:
        return

    url = SPLUNK["url"]

    headers = {
        "Authorization": "Splunk " + SPLUNK["token"],
        "Content-Type": "application/json"
    }

    payload = {
        "time": event.get("timestamp", time.time()),
        "index": SPLUNK["index"],
        "sourcetype": SPLUNK["sourcetype"],
        "event": event
    }

    try:

        response = requests.post(
            url,
            headers=headers,
            json=payload,
            verify=SPLUNK["verify_ssl"],
            timeout=3
        )

        response.raise_for_status()

    except requests.RequestException as exc:

        print(
            "[HEC ERROR]",
            str(exc),
            flush=True
        )


# -----------------------------------
# JSON EVENT
# -----------------------------------

def emit_event(rule, severity, message, **fields):

    global EVENT_COUNT

    event = {
        "event_type": "plc_s7_ids",
        "timestamp": time.time(),
        "timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat(),

        "rule": rule,
        "severity": severity,
        "message": message,

        "plc_ip": PLC_IP,
        **fields
    }

    with LOCK:

        EVENT_COUNT += 1

        with open(
            "output/ids_events.jsonl",
            "a",
            encoding="utf-8"
        ) as f:

            f.write(json.dumps(event) + "\n")

    print(
        f"[{severity}] {rule}: {message}",
        flush=True
    )

    send_to_splunk(event)


# -----------------------------------
# S7COMM PARSER
# -----------------------------------

def parse_s7_stream(data):

    results = []

    pos = 0

    while pos + 4 <= len(data):

        if data[pos] != 0x03 or data[pos + 1] != 0x00:

            pos += 1
            continue

        length = int.from_bytes(
            data[pos + 2:pos + 4],
            "big"
        )

        if length < 7:
            pos += 1
            continue

        if pos + length > len(data):
            break

        tpkt = data[pos + 4:pos + length]

        pos += length

        if len(tpkt) < 7:
            continue

        cotp_length = tpkt[0]

        if tpkt[1] != 0xF0:
            continue

        offset = 1 + cotp_length

        if offset >= len(tpkt):
            continue

        s7 = tpkt[offset:]

        if len(s7) < 10:
            continue

        if s7[0] != 0x32 or s7[1] != 0x01:
            continue

        param_length = int.from_bytes(
            s7[6:8], "big"
        )

        if 10 + param_length > len(s7):
            continue

        params = s7[10:10 + param_length]

        if not params:
            continue

        fn = params[0]

        function_names = {
            0x04: "READ",
            0x05: "WRITE",
            0xF0: "SETUP"
        }

        result = {
            "function": function_names.get(
                fn, "UNKNOWN"
            ),
            "function_code": fn,
            "items": []
        }

        if fn in (0x04, 0x05) and len(params) >= 2:

            count = params[1]
            offset = 2

            for _ in range(count):

                if offset + 12 > len(params):
                    break

                item = params[offset:offset + 12]
                offset += 12

                if item[0] != 0x12 or item[1] != 0x0A:
                    continue

                area_code = item[8]

                bit_address = (
                    item[9] << 16
                    | item[10] << 8
                    | item[11]
                )

                result["items"].append({

                    "area": {
                        0x81: "I",
                        0x82: "Q",
                        0x83: "M",
                        0x84: "DB"
                    }.get(area_code, "UNKNOWN"),

                    "db": int.from_bytes(
                        item[6:8], "big"
                    ) if area_code == 0x84 else None,

                    "byte_address": bit_address // 8,
                    "bit_address": bit_address % 8,

                    "length": int.from_bytes(
                        item[4:6], "big"
                    )
                })

        results.append(result)

    return results


# -----------------------------------
# IDS DETECTION
# -----------------------------------

def analyze_request(req, src, dst):

    global REQUEST_COUNT

    REQUEST_COUNT += 1

    print(
        f"[S7 REQUEST #{REQUEST_COUNT}] "
        f"{src} -> {dst} | {req['function']}",
        flush=True
    )

    if src != READER_IP:

        emit_event(
            "UNAUTHORIZED_SOURCE",
            "HIGH",
            "Unexpected S7comm request source",
            src_ip=src,
            dst_ip=dst
        )

    if dst != PLC_IP:

        emit_event(
            "UNAUTHORIZED_DESTINATION",
            "HIGH",
            "Unexpected PLC destination",
            src_ip=src,
            dst_ip=dst
        )

    if req["function"] == "WRITE":

        severity = (
            "HIGH"
            if not POLICY["allow_write"]
            else "INFO"
        )

        emit_event(
            "S7_WRITE_REQUEST",
            severity,
            "S7comm write request observed",
            src_ip=src,
            dst_ip=dst,
            items=req["items"]
        )

    for item in req["items"]:

        if item["area"] not in POLICY["allowed_areas"]:

            emit_event(
                "UNAUTHORIZED_AREA",
                "HIGH",
                "Unauthorized PLC memory area",
                src_ip=src,
                item=item
            )

        if (
            item["db"] is not None
            and item["db"] not in POLICY["allowed_db"]
        ):

            emit_event(
                "UNAUTHORIZED_DB",
                "HIGH",
                "Unauthorized DB access",
                src_ip=src,
                item=item
            )


# -----------------------------------
# TCP PAYLOAD HANDLER
# -----------------------------------

def process_packet(packet):

    global PACKET_COUNT

    if IP not in packet or TCP not in packet:
        return

    tcp = packet[TCP]

    if tcp.sport != PORT and tcp.dport != PORT:
        return

    with LOCK:
        PACKET_COUNT += 1
        count = PACKET_COUNT

    if count % 100 == 0:

        print(
            f"[CAPTURE] Packets: {count} | "
            f"S7 Requests: {REQUEST_COUNT} | "
            f"Events: {EVENT_COUNT}",
            flush=True
        )

    if not packet.haslayer(Raw):
        return

    payload = bytes(packet[Raw].load)

    requests = parse_s7_stream(payload)

    for req in requests:

        analyze_request(
            req,
            packet[IP].src,
            packet[IP].dst
        )


# -----------------------------------
# OFFLINE MODE
# -----------------------------------

def offline_mode(filename):

    global PACKET_COUNT

    print("[OFFLINE] Starting PCAPNG analysis", flush=True)

    start = time.time()

    try:

        with PcapReader(filename) as capture:

            for packet in capture:

                process_packet(packet)

                if PACKET_COUNT % 1000 == 0:

                    print(
                        f"[OFFLINE] Processed "
                        f"{PACKET_COUNT} packets",
                        flush=True
                    )

    except Exception as exc:

        print("[OFFLINE ERROR]", exc, flush=True)
        return

    print(
        f"[OFFLINE COMPLETE] "
        f"Packets={PACKET_COUNT}, "
        f"Requests={REQUEST_COUNT}, "
        f"Events={EVENT_COUNT}, "
        f"Time={time.time() - start:.2f}s",
        flush=True
    )


# -----------------------------------
# LIVE MODE
# -----------------------------------

def live_mode(interface):

    print("=" * 55, flush=True)
    print("PLC S7comm LIVE IDS", flush=True)
    print("=" * 55, flush=True)

    print("Interface:", interface, flush=True)
    print("PLC:", PLC_IP, flush=True)
    print("Reader:", READER_IP, flush=True)
    print("Port:", PORT, flush=True)

    print("[LIVE] Waiting for S7comm traffic...", flush=True)

    try:

        sniff(
            iface=interface,
            filter=f"tcp port {PORT}",
            prn=process_packet,
            store=False
        )

    except KeyboardInterrupt:

        print("[LIVE] Capture stopped", flush=True)

    except Exception as exc:

        print("[LIVE ERROR]", exc, flush=True)


# -----------------------------------
# MAIN
# -----------------------------------

if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--mode",
        choices=["offline", "live"],
        required=True
    )

    parser.add_argument(
        "--pcap",
        default="plc_test.pcapng"
    )

    parser.add_argument(
        "--interface",
        default=None
    )

    args = parser.parse_args()

    if args.mode == "offline":

        offline_mode(args.pcap)

    elif args.mode == "live":

        live_mode(args.interface)