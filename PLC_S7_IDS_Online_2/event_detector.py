
from datetime import datetime, timezone


class EventDetector:

    def __init__(self, config):
        self.config = config

        self.allowed_db_numbers = set(
            config.get("allowed_db_numbers", [])
        )

        self.allow_write = bool(
            config.get("allow_write", False)
        )

        self.last_request_time = {}

    def process(self, parsed, src_ip, dst_ip, timestamp):
        now = timestamp or datetime.now(timezone.utc)

        if isinstance(now, (int, float)):
            event_time = datetime.fromtimestamp(
                now, tz=timezone.utc
            )
        else:
            event_time = now

        event = {
            "event_time": event_time.isoformat(),
            "device": self.config.get("device", "PLC"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "event_type": parsed.event_type,
            "rosctr": parsed.rosctr,
            "pdu_reference": parsed.pdu_reference,
            "function": parsed.function,
            "db_number": parsed.db_number,
            "area": parsed.area,
            "address": parsed.address,
            "bit_offset": parsed.bit_offset,
            "item_count": parsed.item_count,
            "parse_status": parsed.parse_status,
            "is_alert": False,
            "severity": "INFO",
            "message": "S7comm packet parsed",
        }

        # Unauthorized write request.
        if (
            parsed.event_type == "S7_WRITE_VAR_REQUEST"
            and not self.allow_write
        ):
            event.update({
                "is_alert": True,
                "severity": "HIGH",
                "message": "S7comm WRITE request detected",
                "alert_type": "UNAUTHORIZED_WRITE_REQUEST",
            })

        # Access to a DB outside the configured allowlist.
        if (
            parsed.db_number is not None
            and self.allowed_db_numbers
            and parsed.db_number not in self.allowed_db_numbers
        ):
            event.update({
                "is_alert": True,
                "severity": "HIGH",
                "message": (
                    f"Access to unexpected DB{parsed.db_number}"
                ),
                "alert_type": "UNEXPECTED_DB_ACCESS",
            })

        # Preserve the parsed request/response direction.
        event["message_kind"] = {
            0x01: "REQUEST",
            0x02: "ACK",
            0x03: "RESPONSE",
            0x07: "USERDATA",
        }.get(parsed.rosctr, "UNKNOWN")

        return event
