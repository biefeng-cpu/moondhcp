///|
/// Find the first option with the given RFC 2132 code in a parsed
/// message. Returns None when absent. End/Pad markers are skipped.
pub fn DhcpMessage::get_option(self : DhcpMessage, code : Int32) -> DhcpOption? {
  for opt in self.options {
    match opt {
      Pad => continue
      End => continue
      Raw(c, _) => if c == code { return Some(opt) }
      _ =>
        if wire_code(opt) == code {
          return Some(opt)
        }
    }
  }
  None
}

///|
/// Wire code of a typed option (inverse of the decode table).
fn wire_code(opt : DhcpOption) -> Int32 {
  match opt {
    Pad => 0
    SubnetMask(_) => 1
    TimeOffset(_) => 2
    Router(_) => 3
    DnsServers(_) => 6
    Hostname(_) => 12
    DomainName(_) => 15
    RouterDiscovery(_) => 19
    BroadcastAddress(_) => 28
    NtpServers(_) => 42
    RequestedAddress(_) => 50
    LeaseTime(_) => 51
    MessageType(_) => 53
    ServerIdentifier(_) => 54
    ParameterRequestList(_) => 55
    MaxMessageSize(_) => 57
    RenewalTime(_) => 58
    RebindingTime(_) => 59
    VendorClass(_) => 60
    ClientIdentifier(_) => 61
    TftpServerName(_) => 66
    BootfileName(_) => 67
    End => 255
    Raw(c, _) => c
  }
}

///|
/// Human-readable one-line summary of an option, for teaching output.
fn option_summary(opt : DhcpOption) -> String {
  match opt {
    Pad => "0   Pad"
    End => "255 End"
    SubnetMask(ip) => "1   SubnetMask      \{ip}"
    TimeOffset(sec) => "2   TimeOffset       \{sec}s"
    Router(list) => "3   Router           \{show_ip_list(list)}"
    DnsServers(list) => "6   DnsServers       \{show_ip_list(list)}"
    Hostname(name) => "12  Hostname         \{name}"
    DomainName(name) => "15  DomainName       \{name}"
    RouterDiscovery(flag) => "19  RouterDiscovery  \{flag}"
    BroadcastAddress(ip) => "28  BroadcastAddress \{ip}"
    NtpServers(list) => "42  NtpServers       \{show_ip_list(list)}"
    RequestedAddress(ip) => "50  RequestedIP      \{ip}"
    LeaseTime(sec) => "51  LeaseTime        \{sec}s"
    MessageType(t) => "53  MessageType      \{msg_type_name(t)}"
    ServerIdentifier(ip) => "54  ServerIdentifier \{ip}"
    ParameterRequestList(codes) => "55  ParameterRequest \{show_int_list(codes)}"
    MaxMessageSize(sz) => "57  MaxMessageSize   \{sz}"
    RenewalTime(sec) => "58  RenewalTime(T1)  \{sec}s"
    RebindingTime(sec) => "59  RebindingTime(T2) \{sec}s"
    VendorClass(name) => "60  VendorClass      \{name}"
    ClientIdentifier(bytes) => "61  ClientId         \{show_bytes(bytes)}"
    TftpServerName(name) => "66  TftpServerName   \{name}"
    BootfileName(name) => "67  BootfileName     \{name}"
    Raw(code, bytes) => "\{code} Raw(\{show_bytes(bytes)})"
  }
}

///|
fn msg_type_name(t : MsgType) -> String {
  match t {
    Discover => "Discover"
    Offer => "Offer"
    Request => "Request"
    Decline => "Decline"
    Ack => "Ack"
    Nak => "Nak"
    Release => "Release"
    Inform => "Inform"
  }
}

///|
fn show_ip_list(list : Array[String]) -> String {
  let sb = StringBuilder()
  let mut i = 0
  while i < list.length() {
    if i > 0 {
      sb.write_string(", ")
    }
    sb.write_string(list[i])
    i = i + 1
  }
  sb.to_string()
}

///|
fn show_int_list(list : Array[Int32]) -> String {
  let sb = StringBuilder()
  let mut i = 0
  while i < list.length() {
    if i > 0 {
      sb.write_string(",")
    }
    sb.write_string("\{list[i]}")
    i = i + 1
  }
  sb.to_string()
}

///|
fn show_bytes(data : Bytes) -> String {
  let sb = StringBuilder()
  let mut i = 0
  while i < data.length() {
    if i > 0 {
      sb.write_string(":")
    }
    sb.write_string(hex_byte(data.get(i).unwrap().to_int()))
    i = i + 1
  }
  sb.to_string()
}

///|
fn hex_digit(n : Int) -> String {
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
fn hex_byte(v : Int) -> String {
  let hi = (v >> 4) & 0xF
  let lo = v & 0xF
  hex_digit(hi) + hex_digit(lo)
}

///|
/// Produce a teaching-oriented dissection of a message: BOOTP header
/// fields with offsets, then the decoded option table — the same
/// structure Wireshark shows for a DHCP frame.
pub fn DhcpMessage::dump(self : DhcpMessage) -> String {
  let sb = StringBuilder()
  sb.write_string("DHCP \{msg_type_name_opt(self)}\n")
  sb.write_string("op=\{op_name(self.op)} htype=\{self.htype} hlen=\{self.hlen} hops=\{self.hops}\n")
  sb.write_string("xid=0x\{hex_u32(self.xid)} secs=\{self.secs} flags=0x\{hex_u32(self.flags)}\n")
  sb.write_string("ciaddr=\{self.ciaddr} yiaddr=\{self.yiaddr}\n")
  sb.write_string("siaddr=\{self.siaddr} giaddr=\{self.giaddr}\n")
  sb.write_string("chaddr=\{show_bytes(self.chaddr)}\n")
  if self.sname != "" {
    sb.write_string("sname=\{self.sname}\n")
  }
  if self.file != "" {
    sb.write_string("file=\{self.file}\n")
  }
  sb.write_string("--- options ---\n")
  for opt in self.options {
    sb.write_string(option_summary(opt))
    sb.write_char('\n')
  }
  sb.to_string()
}

///|
fn msg_type_name_opt(msg : DhcpMessage) -> String {
  match msg.get_option(53) {
    Some(MessageType(t)) => msg_type_name(t)
    _ => "(no message type)"
  }
}

///|
fn op_name(op : Op) -> String {
  match op {
    BootRequest => "BOOTREQUEST(1)"
    BootReply => "BOOTREPLY(2)"
  }
}

///|
fn hex_u32(v : Int32) -> String {
  hex_digit(((v >> 28) & 0xF).to_int()) +
  hex_digit(((v >> 24) & 0xF).to_int()) +
  hex_digit(((v >> 20) & 0xF).to_int()) +
  hex_digit(((v >> 16) & 0xF).to_int()) +
  hex_digit(((v >> 12) & 0xF).to_int()) +
  hex_digit(((v >> 8) & 0xF).to_int()) +
  hex_digit(((v >> 4) & 0xF).to_int()) +
  hex_digit((v & 0xF).to_int())
}
