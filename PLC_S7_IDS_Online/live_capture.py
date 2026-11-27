import csv
import logging
import shutil
import subprocess
import sys
from s7_parser import parse_tshark_row

# Only fields verified in Wireshark's current S7comm display-filter reference.
BASE_FIELDS = [
    "frame.number", "frame.time_epoch",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream",
    "s7comm.header.rosctr", "s7comm.header.pduref",
    "s7comm.param.func", "s7comm.param.item.db",
    "s7comm.param.item.area", "s7comm.param.item.address",
    "s7comm.data.returncode"
]

class LiveCapture:
    def __init__(self, cfg, hec, detector, logger):
        self.cfg = cfg
        self.hec = hec
        self.detector = detector
        self.logger = logger
        self.tshark = cfg.get("tshark_path") or shutil.which("tshark")
        if not self.tshark:
            raise RuntimeError("tshark.exe not found. Install Wireshark with TShark.")
        self.available_fields = self._get_available_fields()
        self.fields = [f for f in BASE_FIELDS if f in self.available_fields]
        required = ["frame.number", "ip.src", "ip.dst", "tcp.srcport",
                    "tcp.dstport", "s7comm.header.rosctr"]
        missing = [f for f in required if f not in self.fields]
        if missing:
            raise RuntimeError(f"Required TShark fields missing: {missing}")
        self.logger.info("TShark fields enabled: %s", ", ".join(self.fields))

    def _get_available_fields(self):
        proc = subprocess.run(
            [self.tshark, "-G", "fields"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30
        )
        if proc.returncode != 0:
            raise RuntimeError(f"tshark -G fields failed: {proc.stderr[-1000:]}")
        names = set()
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0] == "F":
                names.add(parts[2])
        return names

    def run(self):
        cmd = [
            self.tshark, "-n",
            "-i", str(self.cfg["interface"]),
            "-f", self.cfg.get("capture_filter", "tcp port 102"),
            "-Y", self.cfg.get("display_filter", "s7comm"),
            "-l", "-T", "fields",
            "-E", "header=n",
            "-E", "separator=/t",
            "-E", "quote=d",
            "-E", "occurrence=a",
            "-E", "aggregator=,",
        ]
        for field in self.fields:
            cmd.extend(["-e", field])

        self.logger.info("Starting live S7comm capture on interface %s", self.cfg["interface"])
        self.logger.info("Capture filter: %s | Display filter: %s",
                          self.cfg.get("capture_filter"), self.cfg.get("display_filter"))
        self.logger.info("Command: %s", subprocess.list2cmdline(cmd))

        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", bufsize=1
        )
        reader = csv.reader(proc.stdout, delimiter="\t", quotechar='"')
        field_map = self.fields
        count = 0

        try:
            for values in reader:
                if not values:
                    continue
                if len(values) < len(field_map):
                    values += [""] * (len(field_map) - len(values))
                row = dict(zip(field_map, values))
                event = parse_tshark_row(row, self.cfg)

                # Exclude non-PLC and non-reader flows, but keep both directions.
                if {event.get("src_ip"), event.get("dst_ip")} != {
                    self.cfg["plc_ip"], self.cfg["reader_ip"]
                }:
                    continue

                self.hec.submit(event)
                for alert in self.detector.inspect(event):
                    self.hec.submit(alert)
                    self.logger.warning("%s: %s", alert["event_type"], alert["message"])

                count += 1
                if count % 100 == 0:
                    self.logger.info("Parsed %d S7comm messages", count)

                if proc.poll() is not None:
                    break
        except KeyboardInterrupt:
            self.logger.info("Shutdown requested by user")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stderr:
                err = proc.stderr.read()
                if err.strip():
                    self.logger.error("TShark: %s", err[-2000:])
        if proc.returncode not in (0, None, 1):
            self.logger.error("TShark exited with code %s", proc.returncode)
