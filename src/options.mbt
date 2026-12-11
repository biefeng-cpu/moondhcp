///|
/// Magic cookie that must precede options (RFC 2131 section 3).
pub const MAGIC_COOKIE : Int32 = 0x63825363

///|
/// Parse the option region (starting right after the magic cookie)
/// until End (255) or end of data.
fn parse_options(data : Bytes, at : Int32) -> Array[DhcpOption] raise {
  let options : Array[DhcpOption] = []
  let mut i = at
  while i < data.length() {
    let code = get_u8(data, i)
    if code == 0 {
      options.push(Pad)
      i = i + 1
      continue
    }
    if code == 255 {
      options.push(End)
      return options
    }
    guard i + 1 < data.length() else {
      raise Truncated("truncated option header at \{i}")
    }
    let len = get_u8(data, i + 1)
    guard i + 2 + len <= data.length() else {
      raise Truncated("option \{code} payload truncated at \{i}")
    }
    let payload = data.clamped_view(start=i + 2, end=i + 2 + len)
    options.push(decode_option(code, payload))
    i = i + 2 + len
  }
  options
}

///|
/// Decode one option payload into the typed model.
fn decode_option(code : Int32, payload : BytesView) -> DhcpOption raise {
  let as_bytes : Bytes = view_to_bytes(payload)
  match code {
    1 => SubnetMask(view_to_ipv4(payload, 4))
    2 => TimeOffset(view_u32(payload, 0))
    3 => Router(decode_ipv4_list(payload))
    6 => DnsServers(decode_ipv4_list(payload))
    12 => Hostname(view_to_string(payload))
    15 => DomainName(view_to_string(payload))
    19 => RouterDiscovery(view_u8(payload, 0) != 0)
    28 => BroadcastAddress(view_to_ipv4(payload, 4))
    42 => NtpServers(decode_ipv4_list(payload))
    50 => RequestedAddress(view_to_ipv4(payload, 4))
    51 => LeaseTime(view_u32(payload, 0))
    53 => {
      let c = view_u8(payload, 0)
      match MsgType::from_code(c) {
        Some(t) => MessageType(t)
        None => Raw(code, as_bytes)
      }
    }
    54 => ServerIdentifier(view_to_ipv4(payload, 4))
    55 => ParameterRequestList(decode_u8_list(payload))
    57 => MaxMessageSize(view_u16(payload, 0))
    58 => RenewalTime(view_u32(payload, 0))
    59 => RebindingTime(view_u32(payload, 0))
    60 => VendorClass(view_to_string(payload))
    61 => ClientIdentifier(as_bytes)
    66 => TftpServerName(view_to_string(payload))
    67 => BootfileName(view_to_string(payload))
    _ => Raw(code, as_bytes)
  }
}

///|
/// Convert one option back into wire bytes: [code, len, payload...].
pub fn encode_option(opt : DhcpOption) -> Array[Byte] raise {
  let buf : Array[Byte] = []
  fn emit(code : Int32, body : Array[Byte]) -> Unit {
    put_u8(buf, code)
    put_u8(buf, body.length())
    for b in body {
      buf.push(b)
    }
  }
  fn ip_body(list : Array[String]) -> Array[Byte] raise {
    let body : Array[Byte] = []
    for ip in list {
      for b in ipv4_to_bytes(ip) {
        body.push(b)
      }
    }
    body
  }
  match opt {
    Pad => put_u8(buf, 0)
    End => put_u8(buf, 255)
    SubnetMask(ip) => emit(1, ipv4_to_bytes(ip))
    TimeOffset(sec) => {
      let body : Array[Byte] = []
      put_u32(body, sec)
      emit(2, body)
    }
    Router(list) => emit(3, ip_body(list))
    DnsServers(list) => emit(6, ip_body(list))
    Hostname(name) => emit(12, string_body(name))
    DomainName(name) => emit(15, string_body(name))
    RouterDiscovery(flag) => {
      let body : Array[Byte] = []
      put_u8(body, if flag { 1 } else { 0 })
      emit(19, body)
    }
    BroadcastAddress(ip) => emit(28, ipv4_to_bytes(ip))
    NtpServers(list) => emit(42, ip_body(list))
    RequestedAddress(ip) => emit(50, ipv4_to_bytes(ip))
    LeaseTime(sec) => {
      let body : Array[Byte] = []
      put_u32(body, sec)
      emit(51, body)
    }
    MessageType(t) => {
      let body : Array[Byte] = []
      put_u8(body, t.code())
      emit(53, body)
    }
    ServerIdentifier(ip) => emit(54, ipv4_to_bytes(ip))
    ParameterRequestList(codes) => {
      let body : Array[Byte] = []
      for c in codes {
        put_u8(body, c)
      }
      emit(55, body)
    }
    MaxMessageSize(sz) => {
      let body : Array[Byte] = []
      put_u16(body, sz)
      emit(57, body)
    }
    RenewalTime(sec) => {
      let body : Array[Byte] = []
      put_u32(body, sec)
      emit(58, body)
    }
    RebindingTime(sec) => {
      let body : Array[Byte] = []
      put_u32(body, sec)
      emit(59, body)
    }
    VendorClass(s) => emit(60, string_body(s))
    ClientIdentifier(bytes) => {
      let body : Array[Byte] = bytes.to_array()
      emit(61, body)
    }
    TftpServerName(s) => emit(66, string_body(s))
    BootfileName(s) => emit(67, string_body(s))
    Raw(code, bytes) => {
      let body : Array[Byte] = bytes.to_array()
      emit(code, body)
    }
  }
  buf
}

///|
/// Read a single byte of a view.
fn view_u8(v : BytesView, at : Int32) -> Int32 raise {
  guard v.length() > at else {
    raise OutOfRange("view index \{at} out of range")
  }
  v[at].to_int()
}

///|
/// Read a big-endian u32 from a view.
fn view_u32(v : BytesView, at : Int32) -> Int32 raise {
  guard v.length() >= at + 4 else { raise OutOfRange("u32 out of range") }
  (view_u8(v, at) << 24) |
  (view_u8(v, at + 1) << 16) |
  (view_u8(v, at + 2) << 8) |
  view_u8(v, at + 3)
}

///|
/// Read a big-endian u16 from a view.
fn view_u16(v : BytesView, at : Int32) -> Int32 raise {
  guard v.length() >= at + 2 else { raise OutOfRange("u16 out of range") }
  (view_u8(v, at) << 8) | view_u8(v, at + 1)
}

///|
/// Encode a string as a payload body (one byte per char, ASCII).
fn string_body(s : String) -> Array[Byte] {
  let body : Array[Byte] = []
  for c in s {
    put_u8(body, c.to_int())
  }
  body
}

///|
/// Require exactly 4 bytes and return the dotted IPv4 string.
fn view_to_ipv4(v : BytesView, expect_len : Int32) -> String raise {
  guard v.length() == expect_len else {
    raise Truncated("option payload length \{v.length()} != \{expect_len}")
  }
  ipv4_from_bytes(view_to_array(v))
}

///|
/// Decode n*4 bytes as a list of dotted IPv4 strings.
fn decode_ipv4_list(v : BytesView) -> Array[String] raise {
  guard v.length() % 4 == 0 && v.length() > 0 else {
    raise Truncated("ip list length \{v.length()} not multiple of 4")
  }
  let out : Array[String] = []
  let mut i = 0
  while i < v.length() {
    out.push(ipv4_from_bytes(view_to_array(v[i:i + 4])))
    i = i + 4
  }
  out
}

///|
/// Decode each byte as an option code (parameter request list).
fn decode_u8_list(v : BytesView) -> Array[Int32] {
  let out : Array[Int32] = []
  for b in v {
    out.push(b.to_int())
  }
  out
}

///|
/// Decode a view as printable ASCII text.
fn view_to_string(v : BytesView) -> String {
  let sb = StringBuilder()
  for b in v {
    sb.write_char(b.to_int().unsafe_to_char())
  }
  sb.to_string()
}
