///|
/// Typed errors raised by the DHCP codec. Each variant names the
/// specific failure so callers can match precisely instead of parsing
/// message strings.
pub(all) suberror DhcpError {
  /// Packet shorter than the 240-byte minimum (236 header + cookie).
  ShortPacket(String)
  /// BOOTP op field is neither 1 (request) nor 2 (reply).
  InvalidOp(String)
  /// Magic cookie 0x63825363 missing or wrong.
  BadCookie(String)
  /// Option region ends mid-TLV or payload length mismatch.
  Truncated(String)
  /// A dotted-quad IPv4 string failed strict validation.
  InvalidIPv4(String)
  /// sname/file field content exceeds its fixed wire width.
  FieldTooLong(String)
  /// chaddr holds fewer bytes than the hlen field claims.
  ChaddrTooShort
  /// Byte/field read outside the buffer.
  OutOfRange(String)
}
