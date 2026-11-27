
from python_s7comm import Client
from time import sleep
from datetime import datetime

# ==========================================
# SIEMENS LOGO! 8 - 230RCE (0BA8)
# S7 COMMUNICATION CLIENT
# ==========================================

PLC_IP = "192.168.0.3"
PLC_PORT = 102

client = Client()

def read_bool(address):
    data = client.read_area(address)
    return bool(data[0])

def read_byte(address):
    data = client.read_area(address)
    return int.from_bytes(data, "big", signed=False)

def read_word(address):
    data = client.read_area(address)
    return int.from_bytes(data, "big", signed=False)

def read_real(address):
    import struct
    data = client.read_area(address)
    return struct.unpack(">f", data)[0]

try:

    print("=" * 55)
    print(" SIEMENS LOGO! 8 - S7COMM MONITOR")
    print("=" * 55)

    # Connect to PLC
    client.connect(
        address=PLC_IP,
        rack=0,
        slot=0,
        port=PLC_PORT
    )

    print("[+] Connected to PLC")

    while True:

        print("\n" + "=" * 55)
        print("Time:", datetime.now())
        print("=" * 55)

        # ----------------------------------
        # 1. VARIABLE MEMORY (VM)
        # ----------------------------------

        print("\n[ VARIABLE MEMORY ]")

        print("VB0 :", read_byte("DB1.0 BYTE 1"))
        print("VW0 :", read_word("DB1.0 WORD 1"))

        # ----------------------------------
        # 2. DIGITAL INPUTS (I)
        # ----------------------------------

        print("\n[ DIGITAL INPUTS ]")

        inputs = read_byte("DB1.1024 BYTE 1")

        for bit in range(8):
            print(f"I{bit+1} = {(inputs >> bit) & 1}")

        # ----------------------------------
        # 3. DIGITAL OUTPUTS (Q)
        # ----------------------------------

        print("\n[ DIGITAL OUTPUTS ]")

        outputs = read_byte("DB1.1064 BYTE 1")

        for bit in range(8):
            print(f"Q{bit+1} = {(outputs >> bit) & 1}")

        # ----------------------------------
        # 4. MERKER FLAGS (M)
        # ----------------------------------

        print("\n[ MERKER FLAGS ]")

        markers = read_byte("DB1.1104 BYTE 1")

        for bit in range(8):
            print(f"M{bit+1} = {(markers >> bit) & 1}")

        # ----------------------------------
        # 5. ANALOG INPUTS (AI)
        # ----------------------------------

        print("\n[ ANALOG INPUTS ]")

        for i in range(4):
            address = 1032 + (i * 2)
            value = read_word(f"DB1.{address} WORD 1")
            print(f"AI{i+1} = {value}")

        # ----------------------------------
        # 6. ANALOG OUTPUTS (AQ)
        # ----------------------------------

        print("\n[ ANALOG OUTPUTS ]")

        for i in range(4):
            address = 1072 + (i * 2)
            value = read_word(f"DB1.{address} WORD 1")
            print(f"AQ{i+1} = {value}")

        # ----------------------------------
        # 7. ANALOG MARKERS (AM)
        # ----------------------------------

        print("\n[ ANALOG MARKERS ]")

        for i in range(4):
            address = 1118 + (i * 2)
            value = read_word(f"DB1.{address} WORD 1")
            print(f"AM{i+1} = {value}")

        sleep(1)

except KeyboardInterrupt:
    print("\n[!] Monitoring stopped")

except Exception as e:
    print("\n[ERROR]", repr(e))

finally:
    try:
        client.disconnect()
    except Exception:
        pass

    print("[+] Disconnected")
