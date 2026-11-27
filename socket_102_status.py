
import socket
from datetime import datetime

PLC_IP = "192.168.0.3"
PLC_PORT = 502
TIMEOUT = 3

print("=" * 45)
print(" Siemens LOGO! - Port Scanner")
print("=" * 45)

print(f"PLC IP   : {PLC_IP}")
print(f"Port     : {PLC_PORT}")
print(f"Protocol : TCP")
print(f"Time     : {datetime.now()}")
print("-" * 45)

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(TIMEOUT)

try:
    result = sock.connect_ex((PLC_IP, PLC_PORT))

    if result == 0:
        print("[+] PORT 102 IS OPEN")
        print("[+] TCP connection successful")
    else:
        print("[-] PORT 102 IS CLOSED or FILTERED")
        print(f"[-] Socket error code: {result}")

except socket.timeout:
    print("[!] CONNECTION TIMEOUT")

except Exception as e:
    print(f"[!] ERROR: {e}")

finally:
    sock.close()

print("=" * 45)
