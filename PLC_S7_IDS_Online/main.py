import argparse
import json
import logging
import os
import sys
from pathlib import Path

from event_detector import EventDetector
from live_capture import LiveCapture
from splunk_hec import SplunkHEC

def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def setup_logging(path):
    log_path = Path(path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(log_path, encoding="utf-8")
        ]
    )
    return logging.getLogger("PLC_S7_IDS")

def main():
    parser = argparse.ArgumentParser(description="Online Siemens S7comm IDS -> Splunk HEC")
    parser.add_argument("--config", default="config.json")
    args = parser.parse_args()

    cfg = load_config(args.config)
    logger = setup_logging(cfg.get("log_file", "logs/plc_s7_ids.log"))

    if os.name != "nt":
        logger.warning("This deployment profile is designed for Windows.")
    logger.info("PLC=%s Reader=%s Interface=%s",
                cfg["plc_ip"], cfg["reader_ip"], cfg["interface"])

    hec = SplunkHEC(cfg, logger)
    hec.start()
    try:
        capture = LiveCapture(cfg, hec, EventDetector(cfg), logger)
        capture.run()
    except Exception:
        logger.exception("IDS stopped due to an error")
        raise
    finally:
        hec.close()
        logger.info("PLC S7 IDS stopped")

if __name__ == "__main__":
    main()
