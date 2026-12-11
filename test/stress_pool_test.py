"""Stress test: exhaust the 50-address pool, verify exhaustion behavior + server survival."""
import socket, struct, sys

def dhcp_pkt(msgtype, xid, mac_bytes):
    pkt = struct.pack("!BBBBIHH", 1, 1, 6, 0, xid, 0, 0x0000)
    pkt += struct.pack("!IIII", 0, 0, 0, 0)
    pkt += mac_bytes + b"\x00" * (16 - len(mac_bytes))
    pkt += b"\x00" * 64 + b"\x00" * 128
    pkt += b"\x63\x82\x53\x63"
    pkt += bytes([53, 1, msgtype]) + b"\xff"
    return pkt

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)

# 60 distinct MACs Discover -> expect 50 offers, then 10 silence (pool full), no crash
offered, silent = 0, 0
for i in range(60):
    mac = bytes([0xDE, 0x00, 0x00, 0x00, (i >> 8) & 0xFF, i & 0xFF])
    s.sendto(dhcp_pkt(1, 0x1000 + i, mac), ("127.0.0.1", 67))
    try:
        data, _ = s.recvfrom(1500)
        offered += 1
    except socket.timeout:
        silent += 1

print(f"pool exhaustion: offered={offered} (expect 50), silent={silent} (expect 10)")

# pool full -> re-discover from an existing MAC should still get an offer (stable lease)
mac0 = bytes([0xDE, 0x00, 0x00, 0x00, 0x00, 0x00])
s.sendto(dhcp_pkt(1, 0x9999, mac0), ("127.0.0.1", 67))
try:
    data, _ = s.recvfrom(1500)
    stable = True
    ip0 = socket.inet_ntoa(data[16:20])
except socket.timeout:
    stable, ip0 = False, "?"

# release one, then a new MAC should get that address
mac49 = bytes([0xDE, 0x00, 0x00, 0x00, 0x00, 49])
s.sendto(dhcp_pkt(7, 0x9998, mac49), ("127.0.0.1", 67))
import time; time.sleep(0.3)
macnew = bytes([0xEE, 0x11, 0x22, 0x33, 0x44, 0x55])
realloc, realloc_ip = False, "?"
for attempt in range(3):
    s.sendto(dhcp_pkt(1, 0x9997, macnew), ("127.0.0.1", 67))
    try:
        data, _ = s.recvfrom(1500)
        realloc_ip = socket.inet_ntoa(data[16:20])
        realloc = True
        break
    except (socket.timeout, ConnectionResetError):
        continue

print(f"existing MAC stable after exhaustion: {stable} ({ip0})")
print(f"released addr re-offered to new MAC: {realloc} ({realloc_ip})")

ok = offered == 50 and silent == 10 and stable and realloc
print(f"\n{'ALL PASS' if ok else 'FAIL'}")
sys.exit(0 if ok else 1)
