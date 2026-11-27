
from python_s7comm import Client
from time import sleep
from datetime import datetime

# ==================================================
# SIEMENS LOGO! 8 - 230RCE (0BA8)
# COMPLETE S7COMM READ-ONLY MONITOR
# ==================================================

PLC_IP = "192.168.0.3"
PLC_PORT = 102

SCAN_INTERVAL = 2
CHUNK_SIZE = 100

DB1_START = 0
DB1_END = 1469

client = Client()


# ==================================================
# S7COMM READ
# ==================================================

def read_db1(offset, length):

    address = f"DB1.{offset} BYTE {length}"

    data = client.read_area(address)

    if data is None:
        raise RuntimeError(
            f"Read failed: {address}"
        )

    data = bytes(data)

    if len(data) != length:
        raise RuntimeError(
            f"Incomplete read: {address}, "
            f"expected {length}, got {len(data)}"
        )

    return data


def read_complete_db1():

    memory = bytearray()

    for offset in range(
        DB1_START,
        DB1_END + 1,
        CHUNK_SIZE
    ):

        length = min(
            CHUNK_SIZE,
            DB1_END + 1 - offset
        )

        block = read_db1(offset, length)

        memory.extend(block)

    return bytes(memory)


# ==================================================
# DATA DECODING
# ==================================================

def get_byte(memory, offset):
    return memory[offset]


def get_word(memory, offset):
    return int.from_bytes(
        memory[offset:offset + 2],
        byteorder="big",
        signed=False
    )


def get_bits(memory, start, byte_count, prefix):

    rows = []

    number = 1

    for offset in range(start, start + byte_count):

        value = memory[offset]

        for bit in range(8):

            state = (value >> bit) & 1

            rows.append([
                f"{prefix}{number}",
                offset,
                bit,
                state,
                "ON" if state else "OFF"
            ])

            number += 1

    return rows


def get_words(memory, start, end, prefix):

    rows = []

    for offset in range(start, end + 1, 2):

        value = get_word(memory, offset)

        rows.append([
            f"{prefix}{(offset-start)//2 + 1}",
            offset,
            value,
            f"0x{value:04X}"
        ])

    return rows


# ==================================================
# TABLE DISPLAY
# ==================================================

def print_table(title, headers, rows):

    print("\n")
    print("=" * 95)
    print(title)
    print("=" * 95)

    if not rows:
        print("No data")
        return

    widths = []

    for i, header in enumerate(headers):

        width = max(
            len(str(header)),
            max(len(str(row[i])) for row in rows)
        )

        widths.append(width)

    header_line = " | ".join(
        str(headers[i]).ljust(widths[i])
        for i in range(len(headers))
    )

    print(header_line)
    print("-" * len(header_line))

    for row in rows:

        print(" | ".join(
            str(row[i]).ljust(widths[i])
            for i in range(len(headers))
        ))


# ==================================================
# RAW DB1 MEMORY DISPLAY
# ==================================================

def print_raw_memory(memory):

    rows = []

    for offset in range(0, len(memory), 16):

        chunk = memory[offset:offset + 16]

        hex_data = " ".join(
            f"{value:02X}" for value in chunk
        )

        ascii_data = "".join(
            chr(value) if 32 <= value <= 126 else "."
            for value in chunk
        )

        rows.append([
            f"{offset:04X}",
            offset,
            hex_data,
            ascii_data
        ])

    print_table(
        "RAW DB1 MEMORY - HEX DUMP",
        ["HEX OFFSET", "DEC OFFSET", "DATA", "ASCII"],
        rows
    )


# ==================================================
# MAIN
# ==================================================

try:

    print("=" * 65)
    print(" SIEMENS LOGO! 8 - S7COMM MONITOR")
    print("=" * 65)

    client.connect(
        address=PLC_IP,
        rack=0,
        slot=0,
        port=PLC_PORT
    )

    print("[+] Connected to PLC")

    while True:

        print("\n")
        print("#" * 95)
        print("SCAN TIME:", datetime.now())
        print("PLC IP:", PLC_IP)
        print("#" * 95)

        # Read entire mapped DB1 image
        memory = read_complete_db1()

        print(
            f"\n[+] DB1 READ SUCCESS: "
            f"{len(memory)} BYTES"
        )

        # ------------------------------------------
        # 1. DIGITAL INPUTS
        # DB1 1024-1031
        # ------------------------------------------

        inputs = get_bits(
            memory, 1024, 8, "I"
        )

        print_table(
            "DIGITAL INPUTS - I",
            ["Address", "DB1 Byte", "Bit", "Value", "Status"],
            inputs
        )

        # ------------------------------------------
        # 2. ANALOG INPUTS
        # DB1 1032-1063
        # ------------------------------------------

        analog_inputs = get_words(
            memory, 1032, 1062, "AI"
        )

        print_table(
            "ANALOG INPUTS - AI",
            ["Address", "DB1 Byte", "Decimal", "Hex"],
            analog_inputs
        )

        # ------------------------------------------
        # 3. DIGITAL OUTPUTS
        # DB1 1064-1071
        # ------------------------------------------

        outputs = get_bits(
            memory, 1064, 8, "Q"
        )

        print_table(
            "DIGITAL OUTPUTS - Q",
            ["Address", "DB1 Byte", "Bit", "Value", "Status"],
            outputs
        )

        # ------------------------------------------
        # 4. ANALOG OUTPUTS
        # DB1 1072-1103
        # ------------------------------------------

        analog_outputs = get_words(
            memory, 1072, 1102, "AQ"
        )

        print_table(
            "ANALOG OUTPUTS - AQ",
            ["Address", "DB1 Byte", "Decimal", "Hex"],
            analog_outputs
        )

        # ------------------------------------------
        # 5. DIGITAL MARKERS
        # DB1 1104-1117
        # ------------------------------------------

        markers = get_bits(
            memory, 1104, 14, "M"
        )

        print_table(
            "DIGITAL MARKERS - M",
            ["Address", "DB1 Byte", "Bit", "Value", "Status"],
            markers
        )

        # ------------------------------------------
        # 6. ANALOG MARKERS
        # DB1 1118-1245
        # ------------------------------------------

        analog_markers = get_words(
            memory, 1118, 1244, "AM"
        )

        print_table(
            "ANALOG MARKERS - AM",
            ["Address", "DB1 Byte", "Decimal", "Hex"],
            analog_markers
        )

        # ------------------------------------------
        # 7. NETWORK DIGITAL INPUTS
        # DB1 1246-1261
        # ------------------------------------------

        network_inputs = get_bits(
            memory, 1246, 16, "NI"
        )

        print_table(
            "NETWORK INPUTS - NI",
            ["Address", "DB1 Byte", "Bit", "Value", "Status"],
            network_inputs
        )

        # ------------------------------------------
        # 8. NETWORK ANALOG INPUTS
        # DB1 1262-1389
        # ------------------------------------------

        network_analog_inputs = get_words(
            memory, 1262, 1388, "NAI"
        )

        print_table(
            "NETWORK ANALOG INPUTS - NAI",
            ["Address", "DB1 Byte", "Decimal", "Hex"],
            network_analog_inputs
        )

        # ------------------------------------------
        # 9. NETWORK DIGITAL OUTPUTS
        # DB1 1390-1405
        # ------------------------------------------

        network_outputs = get_bits(
            memory, 1390, 16, "NQ"
        )

        print_table(
            "NETWORK OUTPUTS - NQ",
            ["Address", "DB1 Byte", "Bit", "Value", "Status"],
            network_outputs
        )

        # ------------------------------------------
        # 10. NETWORK ANALOG OUTPUTS
        # DB1 1406-1469
        # ------------------------------------------

        network_analog_outputs = get_words(
            memory, 1406, 1468, "NAQ"
        )

        print_table(
            "NETWORK ANALOG OUTPUTS - NAQ",
            ["Address", "DB1 Byte", "Decimal", "Hex"],
            network_analog_outputs
        )

        # ------------------------------------------
        # 11. COMPLETE RAW MEMORY
        # ------------------------------------------

        print_raw_memory(memory)

        print("\n[+] SCAN COMPLETED")
        print("[+] READ ONLY - NO PLC DATA MODIFIED")

        sleep(SCAN_INTERVAL)


except KeyboardInterrupt:

    print("\n[!] Monitoring stopped by user")

except Exception as e:

    print("\n[ERROR]", repr(e))

finally:

    try:
        client.disconnect()
    except Exception:
        pass

    print("[+] Disconnected from PLC")
