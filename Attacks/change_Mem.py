
from pyModbusTCP.client import ModbusClient

PLC_IP = "192.168.0.3"
PLC_PORT = 502

# Example test register: VW0
# Modbus address zero-based: 0
TEST_ADDRESS = 0

client = ModbusClient(
    host=PLC_IP,
    port=PLC_PORT,
    auto_open=True,
    timeout=3
)

try:
    if not client.open():
        raise RuntimeError("PLC connection failed")

    print("Connected to LOGO!")

    old_value = client.read_holding_registers(
        TEST_ADDRESS, 1
    )

    if old_value is None:
        raise RuntimeError("Cannot read test register")

    print("Current value:", old_value[0])

    new_value = 999

    confirm = input(
        f"Change test register from {old_value[0]} "
        f"to {new_value}? Type YES: "
    )

    if confirm == "YES":
        success = client.write_single_register(
            TEST_ADDRESS, new_value
        )

        if success:
            print("TEST MODIFICATION SENT")

            verification = client.read_holding_registers(
                TEST_ADDRESS, 1
            )

            print("New value:", verification)

        else:
            print("Write operation failed")

    else:
        print("Test cancelled")

finally:
    client.close()
