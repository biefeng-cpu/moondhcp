///|
/// Helper: build a minimal well-formed client packet with typed options.
fn client_packet(
  xid : Int32,
  mtype : Int32,
  chaddr : Array[Byte],
  extra : Array[@src.DhcpOption],
  ciaddr : String,
) -> Bytes raise {
  let opts : Array[@src.DhcpOption] = []
  opts.push(@src.MessageType(@src.MsgType::from_code(mtype).unwrap()))
  for o in extra {
    opts.push(o)
  }
  opts.push(@src.End)
  let mac = Bytes::from_array(chaddr.unsafe_view(start=0, end=chaddr.length()))
  let msg : @src.DhcpMessage = {
    op: @src.BootRequest,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid,
    secs: 0,
    flags: 0,
    ciaddr,
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: mac,
    sname: "",
    file: "",
    options: opts,
  }
  @src.build_dhcp(msg)
}

///|
/// Helper: parse reply and extract a typed option if present.
fn reply_lease_time(reply : Bytes) -> Int32? raise {
  let msg = @src.parse_dhcp(reply)
  match @src.DhcpMessage::get_option(msg, 51) {
    Some(@src.LeaseTime(sec)) => Some(sec)
    _ => None
  }
}

///|
test "discover gets an offer from the pool" {
  let srv = DhcpServer::new(server_id="192.168.10.1", range_start=0xC0A80A64U, range_size=10)
  let mac = ([0x00, 0x11, 0x22, 0x33, 0x44, 0x55] : Array[Byte])
  let packet = client_packet(0x1234, 1, mac, [], "0.0.0.0")
  let reply = srv.handle_packet(packet).unwrap()
  let msg = @src.parse_dhcp(reply)
  guard! msg.xid == 0x1234
  guard! msg.yiaddr == "192.168.10.100"
  guard! msg.op is @src.BootReply
  guard! reply_lease_time(reply) is Some(_)
  guard! srv.lease_count() == 1
}

///|
test "same mac re-discovers and gets the same address" {
  let srv = DhcpServer::new(server_id="192.168.10.1", range_start=0xC0A80A64U, range_size=10)
  let mac = ([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff] : Array[Byte])
  let p1 = client_packet(1, 1, mac, [], "0.0.0.0")
  let r1 = @src.parse_dhcp(srv.handle_packet(p1).unwrap())
  let p2 = client_packet(2, 1, mac, [], "0.0.0.0")
  let r2 = @src.parse_dhcp(srv.handle_packet(p2).unwrap())
  guard! r1.yiaddr == r2.yiaddr
  guard! srv.lease_count() == 1
}

///|
test "second mac gets the next address" {
  let srv = DhcpServer::new(server_id="192.168.10.1", range_start=0xC0A80A64U, range_size=10)
  let mac1 = ([0x01, 0x01, 0x01, 0x01, 0x01, 0x01] : Array[Byte])
  let mac2 = ([0x02, 0x02, 0x02, 0x02, 0x02, 0x02] : Array[Byte])
  let r1 = @src.parse_dhcp(srv.handle_packet(client_packet(1, 1, mac1, [], "0.0.0.0")).unwrap())
  let r2 = @src.parse_dhcp(srv.handle_packet(client_packet(2, 1, mac2, [], "0.0.0.0")).unwrap())
  guard! r1.yiaddr == "192.168.10.100"
  guard! r2.yiaddr == "192.168.10.101"
}

///|
test "request for the offered address gets an ack" {
  let srv = DhcpServer::new(server_id="192.168.10.1", range_start=0xC0A80A64U, range_size=10)
  let mac = ([0x00, 0x11, 0x22, 0x33, 0x44, 0x55] : Array[Byte])
  let disc = client_packet(1, 1, mac, [], "0.0.0.0")
  let offer = @src.parse_dhcp(srv.handle_packet(disc).unwrap())
  let offered = offer.yiaddr
  let req = client_packet(
    1,
    3,
    mac,
    [@src.RequestedAddress(offered), @src.ServerIdentifier("192.168.10.1")],
    "0.0.0.0",
  )
  let ack = srv.handle_packet(req).unwrap()
  let msg = @src.parse_dhcp(ack)
  guard! msg.yiaddr == offered
  guard! reply_lease_time(ack) is Some(3600)
  // options include server identifier 54
  let mut saw_server = false
  for o in msg.options {
    match o {
      @src.ServerIdentifier("192.168.10.1") => saw_server = true
      _ => ()
    }
  }
  guard! saw_server
}

///|
test "request outside the pool gets a nak" {
  let srv = DhcpServer::new(server_id="192.168.10.1", range_start=0xC0A80A64U, range_size=10)
  let mac = ([0x00, 0x11, 0x22, 0x33, 0x44, 0x55] : Array[Byte])
  let req = client_packet(
    7,
    3,
    mac,
    [@src.RequestedAddress("10.9.9.9")],
    "0.0.0.0",
  )
  let reply = @src.parse_dhcp(srv.handle_packet(req).unwrap())
  let mut is_nak = false
  for o in reply.options {
    match o {
      @src.MessageType(@src.Nak) => is_nak = true
      _ => ()
    }
  }
  guard! is_nak
}

///|
test "release frees the lease for the next client" {
  let srv = DhcpServer::new(server_id="192.168.10.1", range_start=0xC0A80A64U, range_size=1)
  let mac1 = ([0x01, 0x01, 0x01, 0x01, 0x01, 0x01] : Array[Byte])
  let mac2 = ([0x02, 0x02, 0x02, 0x02, 0x02, 0x02] : Array[Byte])
  // pool size 1: mac1 takes the only address, mac2 gets nothing
  ignore(srv.handle_packet(client_packet(1, 1, mac1, [], "0.0.0.0")))
  guard! srv.handle_packet(client_packet(2, 1, mac2, [], "0.0.0.0")) is None
  // mac1 releases; mac2 can now get the address
  ignore(srv.handle_packet(client_packet(3, 7, mac1, [], "192.168.10.100")))
  guard! srv.lease_count() == 0
  let r = @src.parse_dhcp(srv.handle_packet(client_packet(4, 1, mac2, [], "0.0.0.0")).unwrap())
  guard! r.yiaddr == "192.168.10.100"
}

///|
test "garbage payload does not crash the server" {
  let srv = DhcpServer::new()
  let junk = Bytes::from_array(([0x00, 0x01, 0x02] : Array[Byte]).unsafe_view(start=0, end=3))
  try {
    ignore(srv.handle_packet(junk))
    fail("should raise ShortPacket")
  } catch {
    _ => ()
  }
}

///|
test "mac_key formats hlen bytes" {
  let b = Bytes::from_array(
    ([0x00, 0x0b, 0x82, 0x01, 0xfc, 0x42, 0x99, 0x99] : Array[Byte]).unsafe_view(
      start=0,
      end=8,
    ),
  )
  guard! mac_key(b, 6) == "00:0b:82:01:fc:42"
}
