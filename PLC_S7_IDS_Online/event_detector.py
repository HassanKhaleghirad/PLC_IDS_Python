import time

class EventDetector:
    def __init__(self, cfg):
        self.cfg = cfg
        self.last_cycle_start = None
        self.last_request_time = None
        self.request_count_in_cycle = 0

    def inspect(self, event):
        alerts = []
        now = time.time()

        # Security policy: Write requests from the Reader are disallowed by default.
        if event.get("event_type") == "S7_WRITE" and event.get("message_kind") == "REQUEST":
            if not self.cfg.get("allow_write", False):
                alerts.append(self._alert(
                    event, "UNAUTHORIZED_WRITE", "CRITICAL",
                    "S7comm Write Var request observed while writes are disabled by policy"
                ))

        db = event.get("db_number")
        allowed_dbs = self.cfg.get("allowed_db_numbers", [])
        if db is not None and allowed_dbs and db not in allowed_dbs:
            alerts.append(self._alert(
                event, "UNAPPROVED_DB_ACCESS", "WARNING",
                f"Access to DB{db} observed; allowed DB numbers: {allowed_dbs}"
            ))

        # Cycle timing is measured between starts of request bursts, not every S7 packet.
        is_reader_request = (
            event.get("src_ip") == self.cfg["reader_ip"]
            and event.get("message_kind") == "REQUEST"
        )
        if is_reader_request:
            gap_limit = float(self.cfg.get("cycle_gap_seconds", 1.0))
            if self.last_request_time is None or now - self.last_request_time > gap_limit:
                if self.last_cycle_start is not None:
                    interval = now - self.last_cycle_start
                    expected = float(self.cfg.get("expected_cycle_seconds", 2.043))
                    warning = float(self.cfg.get("cycle_warning_seconds", 2.15))
                    critical = float(self.cfg.get("cycle_critical_seconds", 2.50))
                    fast = float(self.cfg.get("cycle_fast_seconds", 1.80))
                    if interval >= critical:
                        alerts.append(self._alert(
                            event, "CYCLE_DELAY_CRITICAL", "CRITICAL",
                            f"Request-cycle interval {interval:.4f}s exceeded {critical:.4f}s",
                            cycle_interval_seconds=round(interval, 4),
                            expected_cycle_seconds=expected
                        ))
                    elif interval >= warning or interval <= fast:
                        alerts.append(self._alert(
                            event, "CYCLE_TIMING_ANOMALY", "WARNING",
                            f"Request-cycle interval {interval:.4f}s differs from baseline {expected:.4f}s",
                            cycle_interval_seconds=round(interval, 4),
                            expected_cycle_seconds=expected
                        ))
                self.last_cycle_start = now
            self.last_request_time = now

        return alerts

    @staticmethod
    def _alert(source, event_type, severity, message, **extra):
        alert = dict(source)
        alert.update(extra)
        alert.update({
            "event_type": event_type,
            "severity": severity,
            "message": message,
            "is_alert": True
        })
        return alert
