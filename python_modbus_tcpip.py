
from pyModbusTCP.client import ModbusClient
import time

PLC_IP = "192.168.0.3"
PLC_PORT = 502

client = ModbusClient(
    host=PLC_IP,
    port=PLC_PORT,
    auto_open=True,
    auto_close=False,
    timeout=3
)

while True:
    try:
        if not client.is_open:
            client.open()

        if client.is_open:
            print("Connected to Siemens LOGO!")

            # Read 5 Holding Registers
            registers = client.read_holding_registers(
                0, 5
            )

            print("Registers:", registers)

        else:
            print("PLC connection failed")

    except Exception as e:
        print("Error:", e)

    time.sleep(2)
