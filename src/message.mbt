///|
/// BOOTP operation code (RFC 2131 section 2).
pub(all) enum Op {
  /// BOOTREQUEST (1): client -> server.
  BootRequest
  /// BOOTREPLY (2): server -> client.
  BootReply
}

///|
/// The DHCP message type carried in option 53 (RFC 2131 section 4.4).
#derive(Eq, Debug)
pub(all) enum MsgType {
  Discover
  Offer
  Request
  Decline
  Ack
  Nak
  Release
  Inform
}

///|
/// Numeric option-53 code of a message type.
pub fn MsgType::code(self : MsgType) -> Int32 {
  match self {
    Discover => 1
    Offer => 2
    Request => 3
    Decline => 4
    Ack => 5
    Nak => 6
    Release => 7
    Inform => 8
  }
}

///|
/// Parse an option-53 code into a message type.
pub fn MsgType::from_code(code : Int32) -> MsgType? {
  match code {
    1 => Some(Discover)
    2 => Some(Offer)
    3 => Some(Request)
    4 => Some(Decline)
    5 => Some(Ack)
    6 => Some(Nak)
    7 => Some(Release)
    8 => Some(Inform)
    _ => None
  }
}

///|
/// Typed model of a DHCP option (RFC 2132). Unknown codes are kept
/// verbatim as Raw so round-trips never lose data.
#derive(Eq, Debug)
pub(all) enum DhcpOption {
  /// Option 0: single zero byte padding.
  Pad
  /// Option 1: subnet mask, dotted IPv4.
  SubnetMask(String)
  /// Option 2: time offset in seconds from UTC (RFC 2132 §8.2).
  TimeOffset(Int32)
  /// Option 3: router addresses.
  Router(Array[String])
  /// Option 6: DNS server addresses.
  DnsServers(Array[String])
  /// Option 12: client host name.
  Hostname(String)
  /// Option 15: domain name of the client (RFC 2132 §3.17).
  DomainName(String)
  /// Option 19: perform router discovery (RFC 2132 §8.3).
  RouterDiscovery(Bool)
  /// Option 28: broadcast address, dotted IPv4 (RFC 2132 §5.3).
  BroadcastAddress(String)
  /// Option 42: NTP server addresses (RFC 2132 §8.3).
  NtpServers(Array[String])
  /// Option 50: requested IP address, dotted IPv4 (RFC 2132 §9.1).
  RequestedAddress(String)
  /// Option 51: IP address lease time in seconds.
  LeaseTime(Int32)
  /// Option 53: DHCP message type.
  MessageType(MsgType)
  /// Option 54: server identifier, dotted IPv4.
  ServerIdentifier(String)
  /// Option 55: parameter request list (option codes).
  ParameterRequestList(Array[Int32])
  /// Option 57: max DHCP message size the client accepts (RFC 2132 §9.10).
  MaxMessageSize(Int32)
  /// Option 58: renewal (T1) time in seconds.
  RenewalTime(Int32)
  /// Option 59: rebinding (T2) time in seconds.
  RebindingTime(Int32)
  /// Option 60: vendor class identifier string (RFC 2132 §9.13).
  VendorClass(String)
  /// Option 61: client identifier.
  ClientIdentifier(Bytes)
  /// Option 66: TFTP server name (RFC 2132 §9.4).
  TftpServerName(String)
  /// Option 67: boot file name (RFC 2132 §9.5).
  BootfileName(String)
  /// Option 255: end marker.
  End
  /// Any other option: code and raw payload.
  Raw(Int32, Bytes)
}

///|
/// Typed DHCP message (RFC 2131 section 2 field layout).
pub(all) struct DhcpMessage {
  /// BOOTREQUEST or BOOTREPLY.
  op : Op
  /// Hardware address type; 1 = Ethernet.
  htype : Int32
  /// Hardware address length; 6 for Ethernet MAC.
  hlen : Int32
  /// Incremented by relay agents.
  hops : Int32
  /// Transaction id, copied between request and reply.
  xid : Int32
  /// Seconds since client began acquisition process.
  secs : Int32
  /// Raw flags field (bit 15 = broadcast).
  flags : Int32
  /// Client IP (set in bound/renewal states).
  ciaddr : String
  /// Your IP: address offered/assigned to the client.
  yiaddr : String
  /// Server IP (next server in boot process).
  siaddr : String
  /// Relay agent IP.
  giaddr : String
  /// Client hardware address, hlen meaningful bytes.
  chaddr : Bytes
  /// Optional server host name, max 64 bytes on wire.
  sname : String
  /// Boot file name, max 128 bytes on wire.
  file : String
  /// RFC 2132 options (in wire order).
  options : Array[DhcpOption]
}

///|
/// Human-readable Show impls so users can print fields directly,
/// e.g. `println("\{msg.op}")` renders `BootRequest`.
pub impl Show for Op with output(self, logger) {
  logger.write_string(match self {
    BootRequest => "BootRequest"
    BootReply => "BootReply"
  })
}

///|
pub impl Show for MsgType with output(self, logger) {
  logger.write_string(match self {
    Discover => "Discover"
    Offer => "Offer"
    Request => "Request"
    Decline => "Decline"
    Ack => "Ack"
    Nak => "Nak"
    Release => "Release"
    Inform => "Inform"
  })
}
