
import argparse
import json
import logging
import os
import sys

from packet_capture import PacketCapture
from splunk_hec import SplunkHEC


def load_config(path):
    if not os.path.isfile(path):
        raise FileNotFoundError(
            f"Configuration file not found: {path}"
        )

    with open(path, "r", encoding="utf-8") as file:
        config = json.load(file)

    required = [
        "plc_ip",
        "reader_ip",
        "hec_url",
        "hec_token",
    ]

    missing = [
        key for key in required
        if not str(config.get(key, "")).strip()
    ]

    if missing:
        raise ValueError(
            "Missing configuration values: "
            + ", ".join(missing)
        )

    return config


def configure_logging(config):
    log_file = config.get(
        "log_file", "logs/plc_s7_ids.log"
    )

    log_level = str(
        config.get("log_level", "DEBUG")
    ).upper()

    numeric_level = getattr(
        logging, log_level, logging.DEBUG
    )

    os.makedirs(
        os.path.dirname(log_file) or ".",
        exist_ok=True
    )

    logging.basicConfig(
        level=numeric_level,
        format=(
            "%(asctime)s.%(msecs)03d "
            "%(levelname)s "
            "%(name)s: %(message)s"
        ),
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.FileHandler(
                log_file,
                encoding="utf-8"
            ),
            logging.StreamHandler(sys.stdout),
        ],
        force=True,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Custom S7comm Network IDS"
    )

    parser.add_argument(
        "--config",
        default="config.json",
        help="Path to config.json",
    )

    args = parser.parse_args()

    config = load_config(args.config)
    configure_logging(config)

    logger = logging.getLogger("PLC_IDS")

    logger.info("=" * 60)
    logger.info("CUSTOM S7COMM NETWORK IDS")
    logger.info("=" * 60)
    logger.info("PLC IP       : %s", config["plc_ip"])
    logger.info("Reader IP    : %s", config["reader_ip"])
    logger.info("Interface    : %s", config.get("interface"))
    logger.info("Capture      : %s", config.get("capture_filter"))
    logger.info("HEC URL      : %s", config["hec_url"])
    logger.info("HEC Index    : %s", config.get("hec_index"))
    logger.info("Log Level    : %s", config.get("log_level", "DEBUG"))
    logger.info("=" * 60)

    hec = None
    capture = None

    try:
        logger.info("[INIT] Initializing Splunk HEC...")

        hec = SplunkHEC(config)
        hec.start()

        logger.info("[INIT] Splunk HEC worker started.")

        logger.info("[INIT] Initializing packet capture...")

        capture = PacketCapture(config, hec)

        logger.info("[INIT] Packet capture initialized.")
        logger.info("[IDS] Starting packet monitoring...")
        logger.info("[IDS] Press Ctrl+C to stop.")

        capture.start()

    except KeyboardInterrupt:
        logger.warning("[SHUTDOWN] Shutdown requested by user.")

    except Exception:
        logger.exception("[FATAL] IDS stopped because of an error.")
        raise

    finally:
        if capture:
            logger.info("[SHUTDOWN] Stopping packet capture...")

        if hec:
            logger.info("[SHUTDOWN] Stopping HEC worker...")
            try:
                hec.stop()
                logger.info("[SHUTDOWN] HEC worker stopped.")
            except Exception:
                logger.exception(
                    "[SHUTDOWN] Error while stopping HEC."
                )

        logger.info("[IDS] IDS stopped.")
        logging.shutdown()


if __name__ == "__main__":
    main()
