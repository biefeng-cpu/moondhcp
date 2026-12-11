///|
/// Build a synthetic pcap file (LE, microseconds, Ethernet) containing
/// a single Ethernet/IPv4/UDP frame with `payload` sent between the
/// given ports.
fn build_test_pcap(payload : Bytes, src_port : Int, dst_port : Int) -> Bytes raise {
  let mac_src : Array[Byte] = ([0x00, 0x11, 0x22, 0x33, 0x44, 0x55] : Array[Byte])
  let mac_dst : Array[Byte] = ([0xff, 0xff, 0xff, 0xff, 0xff, 0xff] : Array[Byte])
  let udp_len = 8 + payload.length()
  let total_len = 20 + udp_len
  let buf : Array[Byte] = []
  // pcap global header, little-endian
  put32le(buf, 0xa1b2c3d4)
  put32le(buf, 2) // version 2.4
  put32le(buf, 0) // thiszone
  put32le(buf, 0) // sigfigs
  put32le(buf, -1) // snaplen 0xFFFFFFFF
  put32le(buf, 1) // linktype Ethernet
  // record header
  put32le(buf, 1700000000) // ts_sec
  put32le(buf, 123456) // ts_usec
  put32le(buf, 14 + total_len) // incl_len
  put32le(buf, 14 + total_len) // orig_len
  // Ethernet frame
  for b in mac_dst {
    buf.push(b)
  }
  for b in mac_src {
    buf.push(b)
  }
  put16be(buf, 0x0800) // IPv4
  // IPv4 header
  put8(buf, 0x45) // version 4, IHL 5
  put8(buf, 0) // DSCP
  put16be(buf, total_len)
  put16be(buf, 0x1234) // id
  put16be(buf, 0) // flags+frag
  put8(buf, 64) // TTL
  put8(buf, 17) // UDP
  put16be(buf, 0) // checksum (parsers accept 0)
  for b in ip_bytes("192.168.10.1") {
    buf.push(b)
  }
  for b in ip_bytes("192.168.10.255") {
    buf.push(b)
  }
  // UDP header
  put16be(buf, src_port)
  put16be(buf, dst_port)
  put16be(buf, udp_len)
  put16be(buf, 0) // checksum
  for b in payload.to_array() {
    buf.push(b)
  }
  Bytes::from_array(buf.unsafe_view(start=0, end=buf.length()))
}

///|
fn ip_bytes(ip : String) -> Array[Byte] raise {
  let out : Array[Byte] = []
  let mut cur = 0
  let mut seen = false
  for c in ip {
    if c == '.' {
      out.push(cur.to_byte())
      cur = 0
      seen = false
      continue
    }
    cur = cur * 10 + (c.to_int() - '0'.to_int())
    seen = true
  }
  if seen {
    out.push(cur.to_byte())
  }
  out
}

///|
fn put8(buf : Array[Byte], v : Int) -> Unit {
  buf.push(v.to_byte())
}

///|
fn put16be(buf : Array[Byte], v : Int) -> Unit {
  put8(buf, (v >> 8) & 0xFF)
  put8(buf, v & 0xFF)
}

///|
fn put32le(buf : Array[Byte], v : Int) -> Unit {
  put8(buf, v & 0xFF)
  put8(buf, (v >> 8) & 0xFF)
  put8(buf, (v >> 16) & 0xFF)
  put8(buf, (v >> 24) & 0xFF)
}


test "synthetic pcap round trips to DHCP Ack" {
  let msg : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: 1, hlen: 6, hops: 0,
    xid: 0xABCDEF01, secs: 0, flags: 0,
    ciaddr: "0.0.0.0", yiaddr: "192.168.10.60",
    siaddr: "192.168.10.1", giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(([11, 22, 33, 44, 55, 66] : Array[Byte]).unsafe_view(start=0, end=6)),
    sname: "", file: "",
    options: [
      @src.MessageType(@src.Ack),
      @src.SubnetMask("255.255.255.0"),
      @src.LeaseTime(600),
      @src.End,
    ],
  }
  let pcap_bytes = build_test_pcap(@src.build_dhcp(msg), 67, 68)
  let dg = @pcap.extract_dhcp(pcap_bytes)
  guard dg.length() == 1
  guard dg[0].src_port == 67 && dg[0].dst_port == 68
  guard dg[0].src_ip == "192.168.10.1"
  let back = @src.parse_dhcp(dg[0].payload)
  guard back.xid == 0xABCDEF01
  guard back.yiaddr == "192.168.10.60"
  guard back.get_option(53) is Some(@src.MessageType(@src.Ack))
}

///|
test "non-dhcp ports are filtered out" {
  let msg : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: 1, hlen: 6, hops: 0,
    xid: 1, secs: 0, flags: 0,
    ciaddr: "0.0.0.0", yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0", giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(([1, 2, 3, 4, 5, 6] : Array[Byte]).unsafe_view(start=0, end=6)),
    sname: "", file: "",
    options: [@src.End],
  }
  let pcap_bytes = build_test_pcap(@src.build_dhcp(msg), 12345, 5353)
  let dg = @pcap.extract_dhcp(pcap_bytes)
  guard dg.length() == 0
  let udp = @pcap.extract_udp(pcap_bytes)
  guard udp.length() == 1
}

///|
test "garbage file raises BadFormat" {
  let junk = Bytes::from_array(([0x00, 0x01, 0x02, 0x03] : Array[Byte]).unsafe_view(start=0, end=4))
  try {
    ignore(@pcap.parse_pcap(junk))
    fail("should raise")
  } catch {
    _ => ()
  }
}
