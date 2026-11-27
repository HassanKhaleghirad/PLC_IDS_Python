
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

try:
    while True:
        try:
            if not client.is_open:
                client.open()

            if client.is_open:

                # Read 8 Digital Inputs (I1 to I8)
                inputs = client.read_discrete_inputs(0, 8)

                if inputs is not None:
                    print("\nConnected to Siemens LOGO!")
                    print("-" * 35)

                    for i, state in enumerate(inputs, start=1):
                        status = "ON (1)" if state else "OFF (0)"
                        print(f"I{i}: {status}")

                else:
                    print("Failed to read PLC inputs")

            else:
                print("PLC connection failed")

        except Exception as e:
            print("Error:", e)

        time.sleep(2)

except KeyboardInterrupt:
    print("\nMonitoring stopped by user.")

finally:
    client.close()
