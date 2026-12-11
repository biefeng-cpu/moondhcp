///|
/// Errors raised while decoding a pcap capture file.
pub(all) suberror PcapError {
  /// File shorter than the 24-byte global header.
  TooShort(String)
  /// Not a pcap file, or a variant we do not support.
  BadFormat(String)
}

///|
///|
/// pcap global file header magic values, as read in little-endian byte
/// order. Writers store the 4-byte magic (0xa1b2c3d4 us / 0xa1b23c4d ns)
/// in their native byte order, so the file bytes — and hence the LE
/// read-back value — identify both the resolution and the endianness.
const PCAP_MAGIC_US_LE : Int = 0xa1b2c3d4 // file bytes a1 b2 c3 d4

///|
const PCAP_MAGIC_US_BE : Int = 0xd4c3b2a1 // file bytes a1 b2 c3 d4, BE writer

///|
const PCAP_MAGIC_NS_LE : Int = 0xa1b23c4d // file bytes 4d 3c b2 a1

///|
const PCAP_MAGIC_NS_BE : Int = 0x4d3cb2a1 // file bytes a1 b2 3c 4d, BE writer

///|
/// Link type: Ethernet (the only one eNSP/Wireshark exports for LAN).
const LINKTYPE_ETHERNET : Int = 1

///|
pub(all) struct PcapPacket {
  /// Capture timestamp, seconds since epoch.
  ts_sec : Int
  /// Capture timestamp, microseconds (or nanoseconds).
  ts_frac : Int
  /// Captured frame bytes.
  data : Bytes
}

///|
fn get_u8(d : Bytes, at : Int) -> Int raise {
  guard at >= 0 && at < d.length() else { raise TooShort("offset \{at}") }
  d.get(at).unwrap().to_int()
}

///|
fn rd_u32_le(d : Bytes, at : Int) -> Int raise {
  get_u8(d, at) |
  (get_u8(d, at + 1) << 8) |
  (get_u8(d, at + 2) << 16) |
  (get_u8(d, at + 3) << 24)
}

///|
fn rd_u32_be(d : Bytes, at : Int) -> Int raise {
  (get_u8(d, at) << 24) |
  (get_u8(d, at + 1) << 16) |
  (get_u8(d, at + 2) << 8) |
  get_u8(d, at + 3)
}

///|
fn rd_u16_be(d : Bytes, at : Int) -> Int raise {
  (get_u8(d, at) << 8) | get_u8(d, at + 1)
}

///|
fn view_arr(d : Bytes, start : Int, end : Int) -> Array[Byte] {
  let out : Array[Byte] = []
  let mut i = start
  while i < end {
    out.push(d.get(i).unwrap())
    i = i + 1
  }
  out
}

///|
fn ip_str(octets : Array[Byte]) -> String {
  "\{octets[0].to_int()}.\{octets[1].to_int()}.\{octets[2].to_int()}.\{octets[3].to_int()}"
}

///|
/// Parse a pcap file (libpcap format) and return all records.
/// Supports both byte orders and micro/nanosecond resolution.
/// Only the Ethernet link type is accepted.
pub fn parse_pcap(data : Bytes) -> Array[PcapPacket] raise {
  guard data.length() >= 24 else { raise TooShort("pcap header") }
  let magic = rd_u32_le(data, 0)
  let big_endian : Bool = match magic {
    PCAP_MAGIC_US_LE | PCAP_MAGIC_NS_LE => false
    PCAP_MAGIC_US_BE | PCAP_MAGIC_NS_BE => true
    _ => raise BadFormat("not a pcap file (magic 0x\{hex8(magic)})")
  }
  let rd32 : (Bytes, Int) -> Int raise = if big_endian {
    rd_u32_be
  } else {
    rd_u32_le
  }
  let linktype = rd32(data, 20)
  guard linktype == LINKTYPE_ETHERNET else {
    raise BadFormat("unsupported link type \{linktype} (need Ethernet)")
  }
  let out : Array[PcapPacket] = []
  let mut at = 24
  while at + 16 <= data.length() {
    let ts_sec = rd32(data, at)
    let ts_frac = rd32(data, at + 4)
    let incl_len = rd32(data, at + 8)
    guard incl_len >= 0 else {
      raise BadFormat("negative record length at offset \{at}")
    }
    // A record length that overruns the file means the capture was cut
    // off (truncated write, killed process, partial transfer). Clamp to
    // what is actually present and keep going, like libpcap readers do.
    let rec_end = if at + 16 + incl_len > data.length() {
      data.length()
    } else {
      at + 16 + incl_len
    }
    out.push({
      ts_sec,
      ts_frac,
      data: Bytes::from_array(view_arr(data, at + 16, rec_end)),
    })
    at = rec_end
  }
  out
}

///|
/// One UDP datagram extracted from a pcap capture.
pub(all) struct UdpDatagram {
  /// Source IPv4 address, dotted.
  src_ip : String
  src_port : Int
  /// Destination IPv4 address, dotted.
  dst_ip : String
  dst_port : Int
  /// UDP payload bytes (the BOOTP/DHCP message).
  payload : Bytes
}

///|
/// Extract all UDP datagrams from a pcap capture by decoding
/// Ethernet -> IPv4 -> UDP frames. Non-IP or non-UDP frames are skipped.
pub fn extract_udp(data : Bytes) -> Array[UdpDatagram] raise {
  let packets = parse_pcap(data)
  let out : Array[UdpDatagram] = []
  for pkt in packets {
    match decode_udp_frame(pkt.data) {
      Some(dg) => out.push(dg)
      None => continue
    }
  }
  out
}

///|
/// Extract DHCP datagrams (UDP port 67 <-> 68) from a pcap capture.
pub fn extract_dhcp(data : Bytes) -> Array[UdpDatagram] raise {
  let all = extract_udp(data)
  let out : Array[UdpDatagram] = []
  for dg in all {
    if (dg.src_port == 67 && dg.dst_port == 68) ||
      (dg.src_port == 68 && dg.dst_port == 67) {
      out.push(dg)
    }
  }
  out
}

///|
/// Decode one captured Ethernet frame into a UDP datagram, if it is an
/// IPv4/UDP frame. Returns None for anything else (ARP, TCP, IPv6, ...).
///|
/// Decode one Ethernet frame into a UDP datagram, if it is an IPv4/UDP
/// frame. Public teaching-level helper: returns None for ARP, TCP and
/// other non-UDP frames.
pub fn decode_frame(frame : Bytes) -> UdpDatagram? raise {
  decode_udp_frame(frame)
}

///|
fn decode_udp_frame(frame : Bytes) -> UdpDatagram? raise {
  // Ethernet: 14 bytes (dst 6, src 6, ethertype 2)
  guard frame.length() >= 14 else { return None }
  let ethertype = rd_u16_be(frame, 12)
  guard ethertype == 0x0800 else { return None } // IPv4 only
  guard frame.length() >= 34 else { return None }
  let ihl = (frame.get(14).unwrap().to_int() & 0x0F) * 4
  guard ihl >= 20 && frame.length() >= 14 + ihl else { return None }
  let proto = frame.get(23).unwrap().to_int()
  guard proto == 17 else { return None } // UDP only
  let src_ip = ip_str(view_arr(frame, 26, 30))
  let dst_ip = ip_str(view_arr(frame, 30, 34))
  let udp_at = 14 + ihl
  guard frame.length() >= udp_at + 8 else { return None }
  let src_port = rd_u16_be(frame, udp_at)
  let dst_port = rd_u16_be(frame, udp_at + 2)
  let udp_len = rd_u16_be(frame, udp_at + 4)
  guard udp_len >= 8 else { return None }
  let payload_end = udp_at + udp_len
  let end = if payload_end > frame.length() {
    frame.length()
  } else {
    payload_end
  }
  let payload = Bytes::from_array(view_arr(frame, udp_at + 8, end))
  Some({ src_ip, src_port, dst_ip, dst_port, payload })
}

///|
fn hex8(v : Int) -> String {
  hex_byte(((v >> 28) & 0xF)) +
  hex_byte(((v >> 24) & 0xF)) +
  hex_byte(((v >> 20) & 0xF)) +
  hex_byte(((v >> 16) & 0xF)) +
  hex_byte(((v >> 12) & 0xF)) +
  hex_byte(((v >> 8) & 0xF)) +
  hex_byte(((v >> 4) & 0xF)) +
  hex_byte((v & 0xF))
}

///|
fn hex_byte(n : Int) -> String {
  match n {
    0 => "0"
    1 => "1"
    2 => "2"
    3 => "3"
    4 => "4"
    5 => "5"
    6 => "6"
    7 => "7"
    8 => "8"
    9 => "9"
    10 => "a"
    11 => "b"
    12 => "c"
    13 => "d"
    14 => "e"
    _ => "f"
  }
}

///|
/// Like extract_dhcp but keeps each datagram's capture timestamp,
/// returned as (packet header, datagram) pairs in capture order.
pub fn extract_dhcp_with_time(data : Bytes) -> Array[(PcapPacket, UdpDatagram)] raise {
  let packets = parse_pcap(data)
  let out : Array[(PcapPacket, UdpDatagram)] = []
  for pkt in packets {
    match decode_udp_frame(pkt.data) {
      Some(dg) =>
        if (dg.src_port == 67 && dg.dst_port == 68) ||
          (dg.src_port == 68 && dg.dst_port == 67) {
          out.push((pkt, dg))
        }
      None => continue
    }
  }
  out
}
