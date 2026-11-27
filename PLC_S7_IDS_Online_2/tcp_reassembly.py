
from collections import defaultdict


class TCPReassembler:
    """
    Basic per-direction TCP stream reassembly.

    Handles:
      - In-order TCP segments
      - Out-of-order segments
      - Retransmissions
      - TPKT framing

    This is an initial implementation. TCP sequence wraparound,
    conflicting overlaps and long-lived flow cleanup need further
    hardening for production deployment.
    """

    def __init__(self):
        self.flows = defaultdict(self._new_flow)

    @staticmethod
    def _new_flow():
        return {
            "next_seq": None,
            "pending": {},
            "buffer": bytearray(),
        }

    def feed(self, flow_key, seq, payload, syn=False, fin=False):
        if not payload:
            return []

        flow = self.flows[flow_key]

        # SYN consumes one sequence number.
        if syn:
            seq += 1

        if flow["next_seq"] is None:
            flow["next_seq"] = seq

        next_seq = flow["next_seq"]

        # Old/retransmitted data: discard already received bytes.
        if seq < next_seq:
            overlap = next_seq - seq
            if overlap >= len(payload):
                return []
            payload = payload[overlap:]
            seq = next_seq

        if seq > next_seq:
            # Keep out-of-order segment.
            existing = flow["pending"].get(seq)
            if existing is None or len(payload) > len(existing):
                flow["pending"][seq] = payload
            return []

        flow["buffer"].extend(payload)
        flow["next_seq"] += len(payload)

        # Append any pending segments that now become contiguous.
        while flow["next_seq"] in flow["pending"]:
            pending_payload = flow["pending"].pop(flow["next_seq"])
            flow["buffer"].extend(pending_payload)
            flow["next_seq"] += len(pending_payload)

        # Keep the stream buffer bounded.
        if len(flow["buffer"]) > 2_000_000:
            del flow["buffer"][:-65536]

        return self._extract_tpkt(flow)

    @staticmethod
    def _extract_tpkt(flow):
        from s7comm_parser import split_tpkt

        packets, remaining = split_tpkt(bytes(flow["buffer"]))
        flow["buffer"] = bytearray(remaining)

        return packets

    def close_flow(self, flow_key):
        self.flows.pop(flow_key, None)
