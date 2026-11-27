
import argparse
import logging
import time
from datetime import datetime

from s7 import Logo


PLC_IP = "192.168.0.3"
PLC_PORT = 102

# Standard example TSAP values.
# These must match the LOGO! communication configuration.
CLIENT_TSAP = 0x0002
SERVER_TSAP = 0x0003

# Select a VM address that is configured and reserved for testing.
# VW100 uses two bytes.
VM_ADDRESS = "VW100"

# Number of read/write cycles.
CYCLES = 20

# Delay between cycles.
INTERVAL_SECONDS = 2.0


def setup_logger():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )


def run_test(cycles, interval, address, write_value=None):
    client = Logo()

    try:
        logging.info("Connecting to LOGO! PLC...")
        logging.info("PLC IP: %s", PLC_IP)
        logging.info("TCP port: %s", PLC_PORT)
        logging.info("VM address: %s", address)

        client.connect(
            PLC_IP,
            CLIENT_TSAP,
            SERVER_TSAP,
            tcp_port=PLC_PORT,
        )

        logging.info("S7 connection established.")

        for cycle in range(1, cycles + 1):
            try:
                logging.info("-" * 55)
                logging.info("Cycle %d/%d", cycle, cycles)

                # 1. Read current value.
                original_value = client.read(address)

                logging.info(
                    "READ  | %s = %s",
                    address,
                    original_value,
                )

                # 2. Write the same value back.
                # This generates a real S7 write request
                # without intentionally changing the value.
                value_to_write = (
                    original_value
                    if write_value is None
                    else write_value
                )

                client.write(address, value_to_write)

                logging.info(
                    "WRITE | %s = %s",
                    address,
                    value_to_write,
                )

                # 3. Read again to verify.
                verified_value = client.read(address)

                logging.info(
                    "VERIFY| %s = %s",
                    address,
                    verified_value,
                )

                success = verified_value == value_to_write

                logging.info(
                    "RESULT| %s",
                    "SUCCESS" if success else "MISMATCH",
                )

                if not success:
                    logging.error(
                        "Read-back verification failed."
                    )

            except Exception:
                logging.exception(
                    "Operation failed in cycle %d",
                    cycle,
                )

            time.sleep(interval)

    finally:
        try:
            client.disconnect()
            logging.info("Disconnected from LOGO! PLC.")
        except Exception:
            pass


def main():
    setup_logger()

    parser = argparse.ArgumentParser(
        description="LOGO! S7comm Read/Write Traffic Generator"
    )

    parser.add_argument(
        "--cycles",
        type=int,
        default=CYCLES,
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=INTERVAL_SECONDS,
    )

    parser.add_argument(
        "--address",
        default=VM_ADDRESS,
    )

    parser.add_argument(
        "--write-value",
        type=int,
        default=None,
        help=(
            "Optional explicit value to write. "
            "Without this option, the existing value is written back."
        ),
    )

    args = parser.parse_args()

    if args.cycles < 1:
        parser.error("--cycles must be at least 1")

    if args.interval < 0.5:
        parser.error("--interval must be at least 0.5 seconds")

    run_test(
        cycles=args.cycles,
        interval=args.interval,
        address=args.address,
        write_value=args.write_value,
    )


if __name__ == "__main__":
    main()
