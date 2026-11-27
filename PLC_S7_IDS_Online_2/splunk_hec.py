
import json
import os
import queue
import threading
import time
import urllib.request
import urllib.error


class SplunkHEC:

    def __init__(self, config):
        self.config = config

        self.url = config["hec_url"].rstrip("/")
        self.token = str(config.get("hec_token", "")).strip()

        if not self.token:
            raise RuntimeError(
                "Splunk HEC token is missing in config.json"
            )

        self.index = config.get("hec_index", "security_logs")
        self.sourcetype = config.get(
            "hec_sourcetype", "plc:s7comm:ids"
        )

        self.batch_size = int(
            config.get("hec_batch_size", 20)
        )

        self.flush_seconds = float(
            config.get("hec_flush_seconds", 2)
        )

        self.timeout = float(
            config.get("hec_timeout_seconds", 8)
        )

        self.spool_file = config.get(
            "spool_file", "spool/hec_failed.jsonl"
        )

        self.verify_tls = bool(
            config.get("hec_verify_tls", True)
        )

        self.events = queue.Queue()
        self.stop_event = threading.Event()
        self.worker = None

        os.makedirs(
            os.path.dirname(self.spool_file) or ".",
            exist_ok=True
        )

    def start(self):
        self._replay_spool()

        self.worker = threading.Thread(
            target=self._worker,
            daemon=True
        )
        self.worker.start()

    def send(self, event):
        self.events.put(event)

    def _make_payload(self, events):
        lines = []

        for event in events:
            envelope = {
                "time": time.time(),
                "index": self.index,
                "sourcetype": self.sourcetype,
                "event": event,
            }

            lines.append(
                json.dumps(envelope, ensure_ascii=False)
            )

        return ("\n".join(lines) + "\n").encode("utf-8")

    def _post(self, events):
        if not events:
            return True

        payload = self._make_payload(events)

        request = urllib.request.Request(
            self.url,
            data=payload,
            headers={
                "Authorization": f"Splunk {self.token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(
                request, timeout=self.timeout
            ) as response:
                body = response.read().decode(
                    "utf-8", errors="replace"
                )

                if response.status != 200:
                    raise RuntimeError(
                        f"HEC HTTP status: {response.status}"
                    )

                result = json.loads(body)

                return result.get("code") == 0

        except Exception as exc:
            print(f"[HEC ERROR] {exc}")
            return False

    def _save_spool(self, events):
        with open(
            self.spool_file, "a", encoding="utf-8"
        ) as file:
            for event in events:
                file.write(
                    json.dumps(event, ensure_ascii=False) + "\n"
                )

    def _replay_spool(self):
        if not os.path.exists(self.spool_file):
            return

        try:
            with open(
                self.spool_file, "r", encoding="utf-8"
            ) as file:
                events = [
                    json.loads(line)
                    for line in file
                    if line.strip()
                ]

            if not events:
                return

            print(
                f"[HEC] Replaying {len(events)} spooled events"
            )

            if self._post(events):
                os.remove(self.spool_file)
            else:
                print("[HEC] Spool replay failed; file retained")

        except Exception as exc:
            print(f"[HEC SPOOL ERROR] {exc}")

    def _worker(self):
        batch = []
        last_flush = time.monotonic()

        while (
            not self.stop_event.is_set()
            or not self.events.empty()
        ):
            try:
                event = self.events.get(timeout=0.2)
                batch.append(event)
            except queue.Empty:
                pass

            elapsed = time.monotonic() - last_flush

            should_flush = (
                len(batch) >= self.batch_size
                or (
                    batch
                    and elapsed >= self.flush_seconds
                )
                or (
                    self.stop_event.is_set()
                    and batch
                )
            )

            if should_flush:
                if not self._post(batch):
                    self._save_spool(batch)

                for _ in batch:
                    self.events.task_done()

                batch = []
                last_flush = time.monotonic()

    def stop(self):
        self.stop_event.set()

        if self.worker:
            self.worker.join(timeout=15)
