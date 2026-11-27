
from pyModbusTCP.client import ModbusClient
import time
import hashlib
import json
from datetime import datetime

PLC_IP = "192.168.0.3"
PLC_PORT = 502
SCAN_INTERVAL = 2

client = ModbusClient(
    host=PLC_IP,
    port=PLC_PORT,
    auto_open=True,
    auto_close=False,
    timeout=5
)

previous_hash = None


def read_bits(function, start, count, chunk_size=1000):
    result = []

    for offset in range(0, count, chunk_size):
        quantity = min(chunk_size, count - offset)

        if function == "di":
            values = client.read_discrete_inputs(
                start + offset, quantity
            )
        else:
            values = client.read_coils(
                start + offset, quantity
            )

        if values is None:
            return None

        result.extend(values)

    return result


def read_registers(function, start, count, chunk_size=100):
    result = []

    for offset in range(0, count, chunk_size):
        quantity = min(chunk_size, count - offset)

        if function == "ir":
            values = client.read_input_registers(
                start + offset, quantity
            )
        else:
            values = client.read_holding_registers(
                start + offset, quantity
            )

        if values is None:
            return None

        result.extend(values)

    return result


def make_hash(data):
    serialized = json.dumps(
        data,
        sort_keys=True
    ).encode("utf-8")

    return hashlib.sha256(serialized).hexdigest()


try:
    while True:

        if not client.is_open:
            client.open()

        if not client.is_open:
            print("PLC connection failed")
            time.sleep(3)
            continue

        # Read PLC data
        plc_data = {
            "INPUTS": read_bits("di", 0, 24),
            "OUTPUTS": read_bits("coil", 8192, 20),
            "MARKERS": read_bits("coil", 8256, 64),
            "V_MEMORY": read_bits("coil", 0, 6800),
            "ANALOG_INPUTS": read_registers("ir", 0, 8),
            "VM_REGISTERS": read_registers("hr", 0, 425),
            "ANALOG_OUTPUTS": read_registers("hr", 512, 8),
            "ANALOG_MARKERS": read_registers("hr", 528, 64)
        }

        # Do not compare incomplete readings
        if any(value is None for value in plc_data.values()):
            print("READ ERROR - Incomplete PLC data")
            time.sleep(SCAN_INTERVAL)
            continue

        # Generate SHA-256
        current_hash = make_hash(plc_data)

        # Compare with previous reading
        if previous_hash is None:
            status = "BASELINE"
        elif current_hash == previous_hash:
            status = "NO"
        else:
            status = "YES"

        print("\n" + "=" * 65)
        print("SIEMENS LOGO! PLC MONITOR")
        print("Time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        print("PLC:", PLC_IP)
        print("CHANGE:", status)
        print("HASH:", current_hash)

        # Show changed data
        if status == "YES":
            print("\nPLC DATA CHANGED")

            for section in plc_data:
                old_hash = None

                # Display current section
                print(f"{section}: {plc_data[section]}")

        elif status == "NO":
            print("\nNo changes detected in PLC data.")

        else:
            print("\nInitial PLC snapshot saved.")

        # Save hash for next comparison
        previous_hash = current_hash

        time.sleep(SCAN_INTERVAL)


except KeyboardInterrupt:
    print("\nMonitoring stopped.")

except Exception as error:
    print("ERROR:", error)

finally:
    client.close()
    print("PLC connection closed.")
