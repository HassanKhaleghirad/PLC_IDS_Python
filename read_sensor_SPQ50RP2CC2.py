
from pyModbusTCP.client import ModbusClient
import time

PLC_IP = "192.168.0.3"
PLC_PORT = 502

client = ModbusClient(
    host=PLC_IP,
    port=PLC_PORT,
    auto_open=True,
    timeout=3
)

print("Connecting to Siemens LOGO!")

try:
    while True:
        # Read physical input I1 (Discrete Input 1)
        inputs = client.read_discrete_inputs(0, 1)

        # Read memory flag M1 (Coil 8257)
        markers = client.read_coils(8256, 1)

        if inputs is None or markers is None:
            print("Communication error:", client.last_error)
        else:
            i1 = inputs[0]
            m1 = markers[0]

            print(
                f"I1: {'ON' if i1 else 'OFF'} | "
                f"M1: {'ON' if m1 else 'OFF'}"
            )

            if i1:
                print("OBJECT DETECTED")
            else:
                print("NO OBJECT")

        print("-" * 40)
        time.sleep(1)

except KeyboardInterrupt:
    print("Monitoring stopped.")

finally:
    client.close()
