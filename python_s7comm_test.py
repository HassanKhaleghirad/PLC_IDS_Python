from python_s7comm import Client

from time import sleep

client = Client()
client.connect("192.168.0.3", 0, 0)

while True:
    sleep(1)
    # Ensure big-endian for Siemens PLCs

    # We use variable memory V0.1
    client.write_area("DB1.0.1 BOOL 1", bool.to_bytes(True, 1, "big"))
    data = client.read_area("DB1.0.1 BOOL 1")
    print(f"DB1.0.1: {bool.from_bytes(data, 'big', signed=False)}")
    sleep(.3)
    client.write_area("DB1.0.1 BOOL 1", bool.to_bytes(False, 1, "big"))
    data = client.read_area("DB1.0.1 BOOL 1")
    print(f"DB1.0.1: {bool.from_bytes(data, 'big', signed=False)}")
    sleep(1)

    # We use memory marker M2 with start byte 1104 and bit 2 (bit start at 0)
    client.write_area("DB1.1104.1 BOOL 1", bool.to_bytes(True, 1, "big"))
    data = client.read_area("DB1.1104.1 BOOL 1")
    print(f"DB1.1104.1: {bool.from_bytes(data, 'big', signed=False)}")
    sleep(.3)
    client.write_area("DB1.1104.1 BOOL 1", bool.to_bytes(False, 1, "big"))
    data = client.read_area("DB1.1104.1 BOOL 1")
    print(f"DB1.1104.1: {bool.from_bytes(data, 'big', signed=False)}")
    sleep(1)

    # Write analog value AM1 start address 1118 with size word
    client.write_area("DB1.1118 WORD 1", int.to_bytes(1234, 2, "big", signed=False))
    # Read analog value AM1 start address 1118 with size word
    data = client.read_area("DB1.1118 WORD 1")
    print(f"DB1.1118: {int.from_bytes(data, 'big', signed=False)}")
    sleep(1)
    client.write_area("DB1.1118 WORD 1", int.to_bytes(3456, 2, "big", signed=False))
    data = client.read_area("DB1.1118 WORD 1")
    print(f"DB1.1118: {int.from_bytes(data, 'big', signed=False)}")
    sleep(1)
    client.write_area("DB1.1118 WORD 1", int.to_bytes(4321, 2, "big", signed=False))
    data = client.read_area("DB1.1118 WORD 1")
    print(f"DB1.1118: {int.from_bytes(data, 'big', signed=False)}")
