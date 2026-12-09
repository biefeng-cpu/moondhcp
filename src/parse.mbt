///|
/// Fixed sizes of the BOOTP header part (RFC 2131 section 2).
const SNAME_LEN : Int32 = 64

///|
const FILE_LEN : Int32 = 128

///|
const HEADER_LEN : Int32 = 236

///|
/// Parse a DHCP message from wire bytes. Validates the BOOTP header
/// sizes and the magic cookie, then decodes the option region.
pub fn parse_dhcp(data : Bytes) -> DhcpMessage raise {
  guard data.length() >= HEADER_LEN + 4 else {
    raise ShortPacket("packet too short: \{data.length()} bytes")
  }
  let op_code = get_u8(data, 0)
  let op = match op_code {
    1 => BootRequest
    2 => BootReply
    _ => raise InvalidOp("invalid op code \{op_code}")
  }
  let cookie = get_u32(data, 236)
  guard cookie == MAGIC_COOKIE else {
    raise BadCookie("bad magic cookie \{cookie}")
  }
  let sname = read_fixed_string(data, 44, SNAME_LEN)
  let file = read_fixed_string(data, 108, FILE_LEN)
  let chaddr_len = get_u8(data, 2)
  let chaddr = view_to_bytes(data.clamped_view(start=28, end=44))
  DhcpMessage::{
    op,
    htype: get_u8(data, 1),
    hlen: chaddr_len,
    hops: get_u8(data, 3),
    xid: get_u32(data, 4),
    secs: get_u16(data, 8),
    flags: get_u16(data, 10),
    ciaddr: bytes_to_ipv4(data, 12),
    yiaddr: bytes_to_ipv4(data, 16),
    siaddr: bytes_to_ipv4(data, 20),
    giaddr: bytes_to_ipv4(data, 24),
    chaddr,
    sname,
    file,
    options: parse_options(data, 240),
  }
}

///|
/// Build wire bytes for a DHCP message. Always terminates the option
/// region with End (255) and pads with zeros up to the BOOTP minimum
/// frame so the result is a well-formed packet.
pub fn build_dhcp(msg : DhcpMessage) -> Bytes raise {
  let buf : Array[Byte] = []
  put_u8(
    buf,
    match msg.op {
      BootRequest => 1
      BootReply => 2
    },
  )
  put_u8(buf, msg.htype)
  put_u8(buf, msg.hlen)
  put_u8(buf, msg.hops)
  put_u32(buf, msg.xid)
  put_u16(buf, msg.secs)
  put_u16(buf, msg.flags)
  for ip in [msg.ciaddr, msg.yiaddr, msg.siaddr, msg.giaddr] {
    for b in ipv4_to_bytes(ip) {
      buf.push(b)
    }
  }
  // chaddr: fixed 16 bytes, hlen meaningful, rest zero.
  let hw = msg.chaddr.to_array()
  guard msg.hlen <= 16 && hw.length() >= msg.hlen else { raise ChaddrTooShort }
  let mut i = 0
  while i < 16 {
    if i < hw.length() {
      buf.push(hw[i])
    } else {
      put_u8(buf, 0)
    }
    i = i + 1
  }
  write_fixed_string(buf, msg.sname, SNAME_LEN)
  write_fixed_string(buf, msg.file, FILE_LEN)
  put_u32(buf, MAGIC_COOKIE)
  let mut saw_end = false
  for opt in msg.options {
    match opt {
      End => {
        saw_end = true
        put_u8(buf, 255)
        break
      }
      _ =>
        for b in encode_option(opt) {
          buf.push(b)
        }
    }
  }
  // Always terminate the option region with End (RFC 2131 section 2),
  // then pad zeros up to the minimum frame so the packet is well-formed.
  if not(saw_end) {
    put_u8(buf, 255)
  }
  // Some DHCP implementations require a minimum packet size; pad zeros.
  let total = 300
  while buf.length() < total {
    put_u8(buf, 0)
  }
  Bytes::from_array(buf.unsafe_view(start=0, end=buf.length()))
}

///|
/// Read a NUL-terminated fixed-width string field.
fn read_fixed_string(data : Bytes, at : Int32, width : Int32) -> String {
  let sb = StringBuilder()
  let mut i = at
  while i < at + width {
    let b = data.get(i).unwrap().to_int()
    if b == 0 {
      break
    }
    sb.write_char(Char::from_int(b))
    i = i + 1
  }
  sb.to_string()
}

///|
/// Write a fixed-width string field padded with zeros; raises when the
/// string does not fit.
fn write_fixed_string(
  buf : Array[Byte],
  s : String,
  width : Int32,
) -> Unit raise {
  guard s.length() <= width else {
    raise FieldTooLong("field longer than \{width}: \{s}")
  }
  for c in s {
    put_u8(buf, c.to_int())
  }
  let mut i = s.length()
  while i < width {
    put_u8(buf, 0)
    i = i + 1
  }
}
