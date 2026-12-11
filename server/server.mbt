///|
/// Mini DHCP server: a teaching-oriented allocator that answers
/// Discover → Offer and Request → Ack exchanges. The packet-level
/// decision logic lives in `handle_packet` (pure, unit-testable); the
/// UDP shell in `cmd/moondhcpd` only moves bytes.
///
/// Lease pool: MAC (chaddr, hex) -> offered/acked IP. Released or
/// expired-style entries are freed on Decline/Release.

///|
/// Convert the first `hlen` bytes of a chaddr into a hex MAC key.
pub fn mac_key(chaddr : Bytes, hlen : Int32) -> String {
  let sb = StringBuilder()
  let n = if hlen <= 0 || hlen > 16 {
    6
  } else {
    hlen.to_int()
  }
  for i in 0..<n {
    let b = chaddr.get(i) |> unwrap_or(0)
    let hi = (b.to_int() >> 4) & 0xF
    let lo = b.to_int() & 0xF
    sb.write_string(nibble_hex(hi) + nibble_hex(lo))
    if i < n - 1 {
      sb.write_string(":")
    }
  }
  sb.to_string()
}

///|
fn unwrap_or(v : Byte?, fallback : Byte) -> Byte {
  match v {
    Some(b) => b
    None => fallback
  }
}

///|
fn nibble_hex(n : Int) -> String {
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
/// Parse "a.b.c.d" into its u32 value (network order interpreted as
/// host integer). 0 on failure.
fn ip_u32(ip : String) -> UInt32 {
  let parts : Array[StringView] = ip.split(".").collect()
  guard parts.length() == 4 else { return 0U }
  let mut v : UInt32 = 0U
  for p in parts {
    let n = try {
      @string.parse_int(p)
    } catch {
      _ => return 0U
    }
    guard n >= 0 && n <= 255 else { return 0U }
    v = (v << 8) | n.reinterpret_as_uint()
  }
  v
}

///|
/// Format a u32 as dotted-quad.
pub fn u32_ip(v : UInt32) -> String {
  "\{((v >> 24) & 0xFFU).to_string()}.\{((v >> 16) & 0xFFU).to_string()}.\{((v >> 8) & 0xFFU).to_string()}.\{(v & 0xFFU).to_string()}"
}

///|
/// Server configuration and lease state.
pub(all) struct DhcpServer {
  /// Dotted IPv4 of this server (option 54).
  server_id : String
  /// Netmask handed out with every lease (option 1).
  netmask : String
  /// Router handed out with every lease (option 3).
  router : String
  /// Lease duration in seconds (option 51).
  lease_time : Int32
  /// First address of the allocation range (inclusive).
  range_start : UInt32
  /// Number of addresses in the allocation range.
  range_size : Int
  /// Allocated leases: MAC key -> IP.
  leases : Map[String, String]
}

///|
/// Create a server handing out `range_size` addresses from
/// `range_start` (e.g. start 192.168.10.100, size 50).
pub fn DhcpServer::new(
  server_id~ : String = "127.0.0.1",
  netmask~ : String = "255.255.255.0",
  router~ : String = "127.0.0.1",
  lease_time~ : Int32 = 3600,
  range_start~ : UInt32 = ip_u32("192.168.10.100"),
  range_size~ : Int = 50,
) -> DhcpServer {
  {
    server_id,
    netmask,
    router,
    lease_time,
    range_start,
    range_size,
    leases: Map([]),
  }
}

///|
/// Allocate (or return the existing) lease for a MAC key. Returns
/// None when the pool is exhausted.
fn DhcpServer::allocate(self : DhcpServer, mac : String) -> String? {
  match self.leases.get(mac) {
    Some(ip) => return Some(ip)
    None => ()
  }
  // Snapshot the leased addresses first: MoonBit Map iteration must
  // not be aborted mid-way on native.
  let used : Array[String] = []
  for _k, ip in self.leases {
    used.push(ip)
  }
  // First-fit over the range: find the first address not leased.
  for i in 0..<self.range_size {
    let candidate = u32_ip(self.range_start + i.reinterpret_as_uint())
    let mut taken = false
    for ip in used {
      if ip == candidate {
        taken = true
        break
      }
    }
    if !taken {
      self.leases.set(mac, candidate)
      return Some(candidate)
    }
  }
  None
}

///|
/// Free the lease bound to a MAC key (Release / Decline).
fn DhcpServer::release_lease(self : DhcpServer, mac : String) -> Unit {
  match self.leases.get(mac) {
    Some(_) => self.leases.remove(mac)
    None => ()
  }
}

///|
/// Allocate a specific address to a MAC (Request path), honoring
/// existing leases of other clients.
fn DhcpServer::allocate_for(self : DhcpServer, mac : String, ip : String) -> String? {
  let used : Array[String] = []
  for _k, other_ip in self.leases {
    used.push(other_ip)
  }
  for other_ip in used {
    if other_ip == ip {
      return None // someone else holds it
    }
  }
  self.leases.set(mac, ip)
  Some(ip)
}

///|
/// Build an Offer/Ack reply echoing xid, chaddr and the lease options.
fn DhcpServer::reply(
  self : DhcpServer,
  msg : @src.DhcpMessage,
  ip : String,
  mtype : @src.MsgType,
) -> Bytes raise {
  let out : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: msg.htype,
    hlen: msg.hlen,
    hops: 0,
    xid: msg.xid,
    secs: 0,
    flags: msg.flags,
    ciaddr: "0.0.0.0",
    yiaddr: ip,
    siaddr: self.server_id,
    giaddr: msg.giaddr,
    chaddr: msg.chaddr,
    sname: "",
    file: "",
    options: [
      @src.MessageType(mtype),
      @src.ServerIdentifier(self.server_id),
      @src.LeaseTime(self.lease_time),
      @src.SubnetMask(self.netmask),
      @src.Router([self.router]),
      @src.End,
    ],
  }
  @src.build_dhcp(out)
}

///|
/// Build a NAK (DHCP NAK, no lease options).
fn DhcpServer::nak(self : DhcpServer, msg : @src.DhcpMessage) -> Bytes raise {
  let out : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: msg.htype,
    hlen: msg.hlen,
    hops: 0,
    xid: msg.xid,
    secs: 0,
    flags: msg.flags,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: self.server_id,
    giaddr: msg.giaddr,
    chaddr: msg.chaddr,
    sname: "",
    file: "",
    options: [@src.MessageType(@src.Nak), @src.End],
  }
  @src.build_dhcp(out)
}

///|
/// Number of currently held leases (for logging/tests).
pub fn DhcpServer::lease_count(self : DhcpServer) -> Int {
  self.leases.length()
}
///|
/// Process one incoming DHCP payload and produce the reply bytes, or
/// None when this message type needs no reply (Release, Decline,
/// unknown types) or the packet is malformed.
pub fn DhcpServer::handle_packet(self : DhcpServer, data : Bytes) -> Bytes? raise {
  let msg = @src.parse_dhcp(data)
  let mac = mac_key(msg.chaddr, msg.hlen)
  let mtype : @src.MsgType? = match @src.DhcpMessage::get_option(msg, 53) {
    Some(@src.MessageType(t)) => Some(t)
    _ => None
  }
  match mtype {
    Some(@src.Discover) =>
      match self.allocate(mac) {
        Some(ip) => Some(self.reply(msg, ip, @src.Offer))
        None => None
      }
    Some(@src.Request) => {
      // Requested address: option 50 if present, else ciaddr.
      let requested : String = match @src.DhcpMessage::get_option(msg, 50) {
        Some(@src.RequestedAddress(ip)) => ip
        Some(_) => ""
        None => msg.ciaddr
      }
      guard requested != "" else { return None }
      // Only answer requests inside our range.
      let in_range = ip_u32(requested) >= self.range_start && ip_u32(requested) < self.range_start + self.range_size.reinterpret_as_uint()
      if in_range {
        match self.leases.get(mac) {
          Some(ip) =>
            if ip == requested {
              return Some(self.reply(msg, ip, @src.Ack))
            } else {
              // Client already holds a different lease; re-offer it.
              return Some(self.reply(msg, ip, @src.Ack))
            }
          None =>
            match self.allocate_for(mac, requested) {
              Some(ip) => return Some(self.reply(msg, ip, @src.Ack))
              None => return Some(self.nak(msg))
            }
        }
      } else {
        Some(self.nak(msg))
      }
    }
    Some(@src.Release) => {
      self.release_lease(mac)
      None
    }
    Some(@src.Decline) => {
      self.release_lease(mac)
      None
    }
    _ => None
  }
}

