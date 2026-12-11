"""Real-socket DORA test against moondhcpd on privileged port 67."""
import socket, struct, sys

def dhcp_pkt(msgtype, xid, mac_bytes, opts=b""):
    # op=1 BOOTREQUEST, htype=1, hlen=6, hops=0
    pkt = struct.pack("!BBBBIHH", 1, 1, 6, 0, xid, 0, 0x0000)
    pkt += struct.pack("!IIII", 0, 0, 0, 0)          # ciaddr yiaddr siaddr giaddr
    pkt += mac_bytes + b"\x00" * (16 - len(mac_bytes))  # chaddr
    pkt += b"\x00" * 64 + b"\x00" * 128              # sname file
    pkt += b"\x63\x82\x53\x63"                       # magic cookie
    pkt += bytes([53, 1, msgtype]) + opts + b"\xff"
    return pkt

def opt50(ip):
    return bytes([50, 4]) + socket.inet_aton(ip)

mac1 = bytes.fromhex("AA1122334455")
mac2 = bytes.fromhex("BB66778899AA")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)

def expect(name, cond, detail):
    print(f"{name}: {detail} {'PASS' if cond else 'FAIL'}")
    return cond

results = []
# 1. Discover -> Offer
xid = 0xAABB0001
s.sendto(dhcp_pkt(1, xid, mac1), ("127.0.0.1", 67))
data, _ = s.recvfrom(1500)
yiaddr = socket.inet_ntoa(data[16:20])
rt = data[4:8]
results.append(expect("1 DISCOVER->OFFER", data[242] == 2 and rt == struct.pack("!I", xid) and yiaddr == "192.168.10.100",
             f"type={data[242]} yiaddr={yiaddr} xid_ok={rt == struct.pack("!I", xid)}"))

# 2. Request -> ACK (option 50)
s.sendto(dhcp_pkt(3, xid + 1, mac1, opt50("192.168.10.100")), ("127.0.0.1", 67))
data, _ = s.recvfrom(1500)
results.append(expect("2 REQUEST->ACK", data[242] == 5, f"type={data[242]} yiaddr={socket.inet_ntoa(data[16:20])}"))

# 3. second client
xid2 = 0xAABB0003
s.sendto(dhcp_pkt(1, xid2, mac2), ("127.0.0.1", 67))
data, _ = s.recvfrom(1500)
results.append(expect("3 CLIENT2 OFFER", socket.inet_ntoa(data[16:20]) == "192.168.10.101", f"yiaddr={socket.inet_ntoa(data[16:20])}"))

# 4. out-of-range request -> NAK
s.sendto(dhcp_pkt(3, xid2 + 1, mac2, opt50("10.9.9.9")), ("127.0.0.1", 67))
data, _ = s.recvfrom(1500)
results.append(expect("4 OUT-OF-RANGE->NAK", data[242] == 6, f"type={data[242]}"))

# 5. Release -> no reply
s.sendto(dhcp_pkt(7, 0xAABB0009, mac1), ("127.0.0.1", 67))
try:
    s.recvfrom(1500)
    silent = False
except socket.timeout:
    silent = True
results.append(expect("5 RELEASE silent", silent, "no reply (timeout as expected)"))

# 6. released MAC re-offered same/valid IP
s.sendto(dhcp_pkt(1, 0xAABB0010, mac1), ("127.0.0.1", 67))
data, _ = s.recvfrom(1500)
ip = socket.inet_ntoa(data[16:20])
results.append(expect("6 RE-OFFER after release", ip == "192.168.10.100", f"yiaddr={ip}"))

# 7. garbage packet -> server stays alive
s.sendto(b"\xff" * 300, ("127.0.0.1", 67))
s.sendto(dhcp_pkt(1, 0xAABB0011, mac2), ("127.0.0.1", 67))
try:
    data, _ = s.recvfrom(1500)
    alive = data[242] == 2
except socket.timeout:
    alive = False
results.append(expect("7 GARBAGE then alive", alive, f"reply type={data[242] if 'data' in locals() else '?'}"))

print(f"\n{sum(results)}/{len(results)} PASS")
sys.exit(0 if all(results) else 1)
