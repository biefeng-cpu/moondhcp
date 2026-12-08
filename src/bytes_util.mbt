///|
/// Read an unsigned byte at `at`; raises Failure when out of range.
pub fn get_u8(data : Bytes, at : Int32) -> Int32 raise Failure {
  guard data.length() > at else {
    raise Failure("byte index \{at} out of range")
  }
  data.get(at).unwrap().to_int()
}

///|
/// Read a big-endian 16-bit unsigned integer at `at`.
pub fn get_u16(data : Bytes, at : Int32) -> Int32 raise Failure {
  (get_u8(data, at) << 8) | get_u8(data, at + 1)
}

///|
/// Read a big-endian 32-bit unsigned integer at `at`.
pub fn get_u32(data : Bytes, at : Int32) -> Int32 raise Failure {
  (get_u16(data, at) << 16) | get_u16(data, at + 2)
}

///|
/// Append one byte to a byte buffer.
pub fn put_u8(buf : Array[Byte], v : Int32) -> Unit {
  buf.push(v.to_byte())
}

///|
/// Append a big-endian 16-bit unsigned integer.
pub fn put_u16(buf : Array[Byte], v : Int32) -> Unit {
  put_u8(buf, (v >> 8) & 0xFF)
  put_u8(buf, v & 0xFF)
}

///|
/// Append a big-endian 32-bit unsigned integer.
pub fn put_u32(buf : Array[Byte], v : Int32) -> Unit {
  put_u8(buf, (v >> 24) & 0xFF)
  put_u8(buf, (v >> 16) & 0xFF)
  put_u8(buf, (v >> 8) & 0xFF)
  put_u8(buf, v & 0xFF)
}

///|
/// Convert a dotted-quad IPv4 string to 4 bytes. Accepts exactly four
/// decimal octets 0-255; raises Failure otherwise.
pub fn ipv4_to_bytes(ip : String) -> Array[Byte] raise Failure {
  let out : Array[Byte] = []
  let mut octet : Int32 = 0
  let mut digits : Int32 = 0
  let mut dots : Int32 = 0
  for c in ip {
    if c == '.' {
      guard digits > 0 && octet <= 255 else {
        raise Failure("invalid IPv4: \{ip}")
      }
      out.push(octet.to_byte())
      octet = 0
      digits = 0
      dots = dots + 1
      continue
    }
    guard c >= '0' && c <= '9' else { raise Failure("invalid IPv4: \{ip}") }
    octet = octet * 10 + (c.to_int() - '0'.to_int())
    digits = digits + 1
    guard digits <= 3 && octet <= 255 else {
      raise Failure("invalid IPv4: \{ip}")
    }
  }
  guard digits > 0 && dots == 3 && octet <= 255 else {
    raise Failure("invalid IPv4: \{ip}")
  }
  out.push(octet.to_byte())
  guard out.length() == 4 else { raise Failure("invalid IPv4: \{ip}") }
  out
}

///|
/// Convert 4 bytes at `at` of `data` to a dotted-quad IPv4 string.
fn bytes_to_ipv4(data : Bytes, at : Int32) -> String raise Failure {
  "\{get_u8(data, at)}.\{get_u8(data, at + 1)}.\{get_u8(data, at + 2)}.\{get_u8(data, at + 3)}"
}

///|
/// Copy a BytesView into an owned Array[Byte].
fn view_to_array(v : BytesView) -> Array[Byte] {
  let out : Array[Byte] = []
  let mut i = 0
  while i < v.length() {
    out.push(v[i])
    i = i + 1
  }
  out
}

///|
/// Copy a BytesView into an owned Bytes value.
fn view_to_bytes(v : BytesView) -> Bytes {
  Bytes::from_array(view_to_array(v))
}

///|
/// Convert 4 bytes into a dotted-quad IPv4 string.
pub fn ipv4_from_bytes(octets : Array[Byte]) -> String {
  "\{octets[0].to_int()}.\{octets[1].to_int()}.\{octets[2].to_int()}.\{octets[3].to_int()}"
}
