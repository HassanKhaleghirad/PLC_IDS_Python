
import logging
from scapy.all import sniff, IP, TCP, Raw, conf

from tcp_reassembly import TCPReassembler
from s7comm_parser import parse_tpkt
from event_detector import EventDetector


class PacketCapture:

    def __init__(self, config, hec):
        self.config = config
        self.hec = hec

        self.plc_ip = config["plc_ip"]
        self.reader_ip = config["reader_ip"]

        self.interface = self._resolve_interface(
            config.get("interface")
        )

        self.reassembler = TCPReassembler()
        self.detector = EventDetector(config)
        self.logger = logging.getLogger("PLC_IDS")

        # Diagnostic counters
        self.packet_count = 0
        self.payload_count = 0
        self.tpkt_count = 0
        self.parsed_count = 0
        self.parse_failed_count = 0
        self.event_count = 0
        self.hec_submit_count = 0
        self.processing_error_count = 0

    @staticmethod
    def _resolve_interface(interface_value):
        if interface_value is None:
            return None

        value = str(interface_value).strip()

        for iface in conf.ifaces.values():
            if (
                str(getattr(iface, "index", "")) == value
                or getattr(iface, "name", "") == value
                or getattr(iface, "description", "") == value
            ):
                return iface

        raise RuntimeError(
            f"Network interface not found in Scapy: {value}. "
            "Check Npcap installation and interface name."
        )

    def _handle_packet(self, packet):
        # Only IPv4/TCP packets are relevant to this implementation.
        if IP not in packet or TCP not in packet:
            return

        ip = packet[IP]
        tcp = packet[TCP]

        if tcp.dport != 102 and tcp.sport != 102:
            return

        valid_pair = (
            ip.src == self.plc_ip and ip.dst == self.reader_ip
        ) or (
            ip.src == self.reader_ip and ip.dst == self.plc_ip
        )

        if not valid_pair:
            return

        self.packet_count += 1

        payload = bytes(packet[Raw].load) if Raw in packet else b""

        self.logger.info(
            "CAPTURED #%d | %s:%d -> %s:%d | flags=%s | "
            "seq=%d | payload=%d bytes",
            self.packet_count,
            ip.src,
            tcp.sport,
            ip.dst,
            tcp.dport,
            str(tcp.flags),
            int(tcp.seq),
            len(payload),
        )

        if not payload:
            self.logger.debug("Packet has no TCP application payload.")
            return

        self.payload_count += 1

        flow_key = (
            ip.src,
            int(tcp.sport),
            ip.dst,
            int(tcp.dport),
        )

        try:
            tpkt_packets = self.reassembler.feed(
                flow_key=flow_key,
                seq=int(tcp.seq),
                payload=payload,
                syn=bool(int(tcp.flags) & 0x02),
                fin=bool(int(tcp.flags) & 0x01),
            )

            self.logger.debug(
                "TCP reassembly returned %d complete TPKT frame(s).",
                len(tpkt_packets),
            )

            capture_time = float(packet.time)

            for tpkt in tpkt_packets:
                self.tpkt_count += 1

                self.logger.info(
                    "TPKT #%d reconstructed | length=%d bytes",
                    self.tpkt_count,
                    len(tpkt),
                )

                try:
                    parsed = parse_tpkt(tpkt)
                except Exception:
                    self.parse_failed_count += 1
                    self.logger.exception(
                        "S7comm parser raised an exception."
                    )
                    continue

                if parsed is None:
                    self.parse_failed_count += 1
                    self.logger.warning(
                        "TPKT was reconstructed but parse_tpkt returned None."
                    )
                    continue

                self.parsed_count += 1

                self.logger.info(
                    "S7 PARSED #%d | %s -> %s | function=%s | pdu=%s",
                    self.parsed_count,
                    ip.src,
                    ip.dst,
                    getattr(parsed, "function", "unknown"),
                    getattr(parsed, "pdu_reference", "unknown"),
                )

                event = self.detector.process(
                    parsed=parsed,
                    src_ip=ip.src,
                    dst_ip=ip.dst,
                    timestamp=capture_time,
                )

                if event is None:
                    self.logger.warning(
                        "EventDetector returned None for parsed S7comm PDU."
                    )
                    continue

                event["src_port"] = int(tcp.sport)
                event["dst_port"] = int(tcp.dport)
                event["tcp_sequence"] = int(tcp.seq)
                event["capture_timestamp"] = capture_time

                if self.config.get("include_data_hex", False):
                    max_bytes = int(
                        self.config.get("max_data_hex_bytes", 64)
                    )
                    event["packet_hex"] = tpkt[:max_bytes].hex()

                self.event_count += 1

                self.logger.info(
                    "EVENT #%d | type=%s | alert=%s | severity=%s",
                    self.event_count,
                    event.get("event_type"),
                    event.get("is_alert"),
                    event.get("severity"),
                )

                if event.get("is_alert"):
                    self.logger.warning(
                        "ALERT: %s",
                        event.get("message", "No alert message"),
                    )

                # This confirms submission to the HEC interface only.
                # Actual HTTP delivery must be confirmed in splunk_hec.py.
                self.logger.info(
                    "Submitting event #%d to HEC...",
                    self.event_count,
                )

                self.hec.send(event)
                self.hec_submit_count += 1

                self.logger.info(
                    "Event #%d passed to HEC.send().",
                    self.event_count,
                )

        except Exception:
            self.processing_error_count += 1
            self.logger.exception("Packet processing failed.")

    def print_statistics(self):
        self.logger.info("=" * 55)
        self.logger.info("PACKET CAPTURE STATISTICS")
        self.logger.info("Matching TCP packets : %d", self.packet_count)
        self.logger.info("Packets with payload : %d", self.payload_count)
        self.logger.info("Reconstructed TPKTs  : %d", self.tpkt_count)
        self.logger.info("Successfully parsed : %d", self.parsed_count)
        self.logger.info("Parse failures      : %d", self.parse_failed_count)
        self.logger.info("Events generated    : %d", self.event_count)
        self.logger.info("HEC.send() calls     : %d", self.hec_submit_count)
        self.logger.info("Processing errors    : %d", self.processing_error_count)
        self.logger.info("=" * 55)

    def start(self):
        capture_filter = self.config.get(
            "capture_filter", "tcp port 102"
        )

        # Print as well as log, so startup is visible even if
        # logging configuration in main.py is incorrect.
        print(
            "[IDS] Starting Scapy packet capture...",
            flush=True,
        )
        print(
            f"[IDS] Interface={self.interface} | Filter={capture_filter}",
            flush=True,
        )
        print(
            f"[IDS] PLC={self.plc_ip} | Reader={self.reader_ip}",
            flush=True,
        )

        self.logger.info(
            "Starting raw packet capture: interface=%s filter=%s",
            self.interface,
            capture_filter,
        )
        self.logger.info(
            "Monitoring PLC=%s Reader=%s",
            self.plc_ip,
            self.reader_ip,
        )

        try:
            sniff(
                iface=self.interface,
                filter=capture_filter,
                prn=self._handle_packet,
                store=False,
            )
        finally:
            self.print_statistics()
