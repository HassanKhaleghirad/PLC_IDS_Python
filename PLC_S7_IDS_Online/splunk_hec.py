import json
import os
import queue
import threading
import time
from pathlib import Path
import requests

class SplunkHEC:
    def __init__(self, cfg, logger):
        self.cfg = cfg
        self.logger = logger
        self.url = cfg["hec_url"]
        self.token = str(cfg.get("hec_token", "")).strip()

        if not self.token:
            raise RuntimeError(
                "HEC token is missing. Set hec_token in config.json."
            )
        self.q = queue.Queue(maxsize=10000)
        self.stop_event = threading.Event()
        self.worker = threading.Thread(target=self._run, name="splunk-hec", daemon=True)
        self.spool = Path(cfg.get("spool_file", "spool/hec_failed.jsonl"))
        self.spool.parent.mkdir(parents=True, exist_ok=True)
        self.session = requests.Session()
        self.verify_tls = bool(cfg.get("hec_verify_tls", False))

    def start(self):
        self.worker.start()

    def submit(self, event):
        try:
            self.q.put_nowait(event)
        except queue.Full:
            self.logger.error("HEC queue full; event written to local spool")
            self._spool([event])

    def close(self):
        self.stop_event.set()
        self.worker.join(timeout=8)

    def _envelope(self, event):
        return {
            "index": self.cfg.get("hec_index", "security_logs"),
            "sourcetype": self.cfg.get("hec_sourcetype", "plc:s7comm:ids"),
            "host": self.cfg.get("device", "Siemens_LOGO"),
            "event": event
        }

    def _post(self, events):
        body = "\n".join(json.dumps(self._envelope(e), ensure_ascii=False) for e in events)
        response = self.session.post(
            self.url,
            data=body.encode("utf-8"),
            headers={
                "Authorization": f"Splunk {self.token}",
                "Content-Type": "application/json"
            },
            timeout=8,
            verify=self.verify_tls
        )
        response.raise_for_status()
        payload = response.json()
        if payload.get("code") != 0:
            raise RuntimeError(f"Splunk HEC rejected events: {payload}")

    def _spool(self, events):
        try:
            with self.spool.open("a", encoding="utf-8") as f:
                for event in events:
                    f.write(json.dumps(event, ensure_ascii=False) + "\n")
        except Exception:
            self.logger.exception("Unable to write HEC spool")

    def _run(self):
        batch_size = int(self.cfg.get("hec_batch_size", 20))
        flush_seconds = float(self.cfg.get("hec_flush_seconds", 2.0))
        pending = []
        last_flush = time.monotonic()

        while not self.stop_event.is_set() or not self.q.empty() or pending:
            timeout = max(0.1, flush_seconds - (time.monotonic() - last_flush))
            try:
                pending.append(self.q.get(timeout=timeout))
            except queue.Empty:
                pass

            if len(pending) >= batch_size or (
                pending and time.monotonic() - last_flush >= flush_seconds
            ) or (self.stop_event.is_set() and pending):
                batch, pending = pending, []
                try:
                    self._post(batch)
                    self.logger.info("Sent %d events to Splunk HEC", len(batch))
                except Exception as exc:
                    self.logger.error("HEC delivery failed: %s", exc)
                    self._spool(batch)
                last_flush = time.monotonic()
