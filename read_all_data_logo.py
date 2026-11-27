
from pyModbusTCP.client import ModbusClient
import time
import os
from datetime import datetime

# ==========================================
# Siemens LOGO! 230RCE - Modbus TCP Monitor
# ==========================================

PLC_IP = "192.168.0.3"
PLC_PORT = 502
SCAN_INTERVAL = 2

# If True, display all 6800 V memory bits.
# If False, display only active V bits.
SHOW_ALL_V_BITS = False

client = ModbusClient(
    host=PLC_IP,
    port=PLC_PORT,
    auto_open=True,
    auto_close=False,
    timeout=5
)


# ==========================================
# Modbus Read Functions
# ==========================================

def read_bits(function, start, count, chunk_size=1000):
    """Read bits in chunks. Modbus addresses here are zero-based."""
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
    """Read 16-bit registers in chunks."""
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


# ==========================================
# Display Functions
# ==========================================

def print_table(title, headers, rows):
    print("\n" + "=" * 75)
    print(title)
    print("=" * 75)

    if not rows:
        print("No data")
        return

    widths = [
        max(len(str(headers[i])),
            max(len(str(row[i])) for row in rows))
        for i in range(len(headers))
    ]

    line = " | ".join(
        str(headers[i]).ljust(widths[i])
        for i in range(len(headers))
    )

    print(line)
    print("-" * len(line))

    for row in rows:
        print(" | ".join(
            str(row[i]).ljust(widths[i])
            for i in range(len(headers))
        ))


def bit_rows(prefix, values, first_number=1, active_only=False):
    rows = []

    if values is None:
        return rows

    for index, value in enumerate(values):
        number = first_number + index

        if active_only and not value:
            continue

        rows.append([
            f"{prefix}{number}",
            1 if value else 0,
            "ON" if value else "OFF"
        ])

    return rows


def register_rows(prefix, values, first_number=1):
    rows = []

    if values is None:
        return rows

    for index, value in enumerate(values):
        rows.append([
            f"{prefix}{first_number + index}",
            value,
            hex(value)
        ])

    return rows


# ==========================================
# Main Monitoring Loop
# ==========================================

try:

    while True:

        if not client.is_open:
            client.open()

        if not client.is_open:
            print("PLC connection failed")
            time.sleep(3)
            continue

        # ----------------------------------
        # 1. Digital Inputs: I1-I24
        # Modbus Discrete Inputs 1-24
        # ----------------------------------

        inputs = read_bits("di", 0, 24)

        # ----------------------------------
        # 2. Digital Outputs: Q1-Q20
        # Coil 8193-8212
        # ----------------------------------

        outputs = read_bits("coil", 8192, 20)

        # ----------------------------------
        # 3. Digital Flags: M1-M64
        # Coil 8257-8320
        # ----------------------------------

        markers = read_bits("coil", 8256, 64)

        # ----------------------------------
        # 4. Variable Memory Bits: V0.0-V850.7
        # Coil 1-6800
        # ----------------------------------

        v_bits = read_bits("coil", 0, 6800)

        # ----------------------------------
        # 5. Analog Inputs: AI1-AI8
        # Input Register 1-8
        # ----------------------------------

        analog_inputs = read_registers("ir", 0, 8)

        # ----------------------------------
        # 6. Variable Memory Words: VW0-VW849
        # Holding Register 1-425
        # ----------------------------------

        vm_registers = read_registers("hr", 0, 425)

        # ----------------------------------
        # 7. Analog Outputs: AQ1-AQ8
        # Holding Register 513-520
        # ----------------------------------

        analog_outputs = read_registers("hr", 512, 8)

        # ----------------------------------
        # 8. Analog Flags: AM1-AM64
        # Holding Register 529-592
        # ----------------------------------

        analog_markers = read_registers("hr", 528, 64)

        # ==================================
        # Display Results
        # ==================================

        os.system("cls" if os.name == "nt" else "clear")

        print("SIEMENS LOGO! 230RCE - LIVE MONITOR")
        print("PLC IP:", PLC_IP)
        print("Time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        print("Connection:", "CONNECTED" if client.is_open else "DISCONNECTED")

        # Digital Inputs
        print_table(
            "DIGITAL INPUTS",
            ["Address", "Value", "Status"],
            bit_rows("I", inputs)
        )

        # Digital Outputs
        print_table(
            "DIGITAL OUTPUTS",
            ["Address", "Value", "Status"],
            bit_rows("Q", outputs)
        )

        # Digital Markers
        print_table(
            "DIGITAL MARKERS",
            ["Address", "Value", "Status"],
            bit_rows("M", markers)
        )

        # Analog Inputs
        print_table(
            "ANALOG INPUT REGISTERS",
            ["Address", "Decimal", "Hex"],
            register_rows("AI", analog_inputs)
        )

        # Analog Outputs
        print_table(
            "ANALOG OUTPUT REGISTERS",
            ["Address", "Decimal", "Hex"],
            register_rows("AQ", analog_outputs)
        )

        # Analog Markers
        print_table(
            "ANALOG MARKERS",
            ["Address", "Decimal", "Hex"],
            register_rows("AM", analog_markers)
        )

        # Variable Memory
        print_table(
            "VARIABLE MEMORY - VW",
            ["Address", "Decimal", "Hex"],
            register_rows("VW", vm_registers, 0)
        )

        # V memory bits
        active_v = bit_rows(
            "V_BIT_",
            v_bits,
            first_number=0,
            active_only=not SHOW_ALL_V_BITS
        )

        print_table(
            "VARIABLE MEMORY BITS - V",
            ["Address", "Value", "Status"],
            active_v
        )

        if v_bits is not None:
            print(
                "\nV Memory: ",
                len(v_bits),
                "bits read | Active:",
                sum(v_bits)
            )

        print("\nPress CTRL+C to stop monitoring.")

        time.sleep(SCAN_INTERVAL)


except KeyboardInterrupt:
    print("\nMonitoring stopped.")

except Exception as error:
    print("Unexpected error:", error)

finally:
    client.close()
    print("PLC connection closed.")
