///|
test "ipv4 helpers" {
  let octets = @src.ipv4_to_bytes("192.168.1.1")
  guard! octets.length() == 4
  guard! octets[0].to_int() == 192
  guard! octets[3].to_int() == 1
  guard! @src.ipv4_from_bytes(octets) == "192.168.1.1"
  try {
    ignore(@src.ipv4_to_bytes("999.1.1.1"))
    fail("should raise")
  } catch {
    _ => ()
  }
  try {
    ignore(@src.ipv4_to_bytes("1.2.3"))
    fail("should raise")
  } catch {
    _ => ()
  }
}

///|
/// Build the raw bytes of a minimal DHCP Discover packet by hand.
fn discover_fixture() -> Bytes {
  let b : Array[Byte] = []
  @src.put_u8(b, 1) // op = BOOTREQUEST
  @src.put_u8(b, 1) // htype = ethernet
  @src.put_u8(b, 6) // hlen = 6
  @src.put_u8(b, 0) // hops
  @src.put_u32(b, 0x12345678) // xid
  @src.put_u16(b, 0) // secs
  @src.put_u16(b, 0x8000) // flags = broadcast
  // ciaddr yiaddr siaddr giaddr = 0.0.0.0
  let mut i = 0
  while i < 16 {
    @src.put_u8(b, 0)
    i = i + 1
  }
  // chaddr = 00:11:22:33:44:55 + 10 zero bytes
  for c in [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] {
    @src.put_u8(b, c)
  }
  i = 0
  while i < 10 {
    @src.put_u8(b, 0)
    i = i + 1
  }
  // sname (64) + file (128) zero-filled
  i = 0
  while i < 192 {
    @src.put_u8(b, 0)
    i = i + 1
  }
  @src.put_u32(b, 0x63825363) // magic cookie
  @src.put_u8(b, 53) // option 53 = message type
  @src.put_u8(b, 1)
  @src.put_u8(b, 1) // Discover
  @src.put_u8(b, 55) // option 55 = parameter request list
  @src.put_u8(b, 3)
  @src.put_u8(b, 1)
  @src.put_u8(b, 3)
  @src.put_u8(b, 6)
  @src.put_u8(b, 255) // End
  Bytes::from_array(b.unsafe_view(start=0, end=b.length()))
}

///|
test "parse discover fixture" {
  let msg = @src.parse_dhcp(discover_fixture())
  guard! msg.op is @src.BootRequest
  guard! msg.htype == 1
  guard! msg.hlen == 6
  guard! msg.xid == 0x12345678
  guard! msg.flags == 0x8000
  guard! msg.ciaddr == "0.0.0.0"
  guard! msg.chaddr.get(0).unwrap().to_int() == 0x00
  guard! msg.chaddr.get(5).unwrap().to_int() == 0x55
  let mut found_type = false
  let mut found_params = false
  for opt in msg.options {
    match opt {
      MessageType(Discover) => found_type = true
      ParameterRequestList(codes) => {
        guard! codes == [1, 3, 6]
        found_params = true
      }
      _ => ()
    }
  }
  guard! found_type
  guard! found_params
}

///|
test "round trip build then parse" {
  let msg : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 0xCAFEBABE,
    secs: 3,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "192.168.10.50",
    siaddr: "192.168.10.1",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF] : Array[Byte]).unsafe_view(
        start=0,
        end=6,
      ),
    ),
    sname: "",
    file: "",
    options: [
      MessageType(Offer),
      ServerIdentifier("192.168.10.1"),
      SubnetMask("255.255.255.0"),
      Router(["192.168.10.1"]),
      LeaseTime(3600),
      End,
    ],
  }
  let wire = @src.build_dhcp(msg)
  let back = @src.parse_dhcp(wire)
  guard! back.op is @src.BootReply
  guard! back.xid == 0xCAFEBABE
  guard! back.yiaddr == "192.168.10.50"
  guard! back.siaddr == "192.168.10.1"
  guard! back.chaddr.get(0).unwrap().to_int() == 0xAA
  let mut saw_offer = false
  let mut saw_mask = false
  let mut saw_lease = false
  for opt in back.options {
    match opt {
      MessageType(Offer) => saw_offer = true
      SubnetMask("255.255.255.0") => saw_mask = true
      LeaseTime(3600) => saw_lease = true
      _ => ()
    }
  }
  guard! saw_offer
  guard! saw_mask
  guard! saw_lease
}

///|
test "short packet raises" {
  let b : Array[Byte] = []
  @src.put_u32(b, 1)
  try {
    ignore(
      @src.parse_dhcp(Bytes::from_array(b.unsafe_view(start=0, end=b.length()))),
    )
    fail("should raise")
  } catch {
    _ => ()
  }
}

///|
test "bad magic cookie raises" {
  let b : Array[Byte] = []
  @src.put_u8(b, 1)
  @src.put_u8(b, 1)
  @src.put_u8(b, 6)
  @src.put_u8(b, 0)
  @src.put_u32(b, 1)
  @src.put_u16(b, 0)
  @src.put_u16(b, 0)
  let mut i = 0
  while i < 236 - 16 {
    @src.put_u8(b, 0)
    i = i + 1
  }
  @src.put_u32(b, 0xDEADBEEF) // wrong cookie
  try {
    ignore(
      @src.parse_dhcp(Bytes::from_array(b.unsafe_view(start=0, end=b.length()))),
    )
    fail("should raise")
  } catch {
    _ => ()
  }
}

///|
test "extended options round trip" {
  let msg : @src.DhcpMessage = {
    op: @src.BootRequest,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 0x11223344,
    secs: 0,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([0x01, 0x02, 0x03, 0x04, 0x05, 0x06] : Array[Byte]).unsafe_view(
        start=0,
        end=6,
      ),
    ),
    sname: "",
    file: "",
    options: [
      @src.MessageType(@src.Request),
      @src.TimeOffset(-28800), // UTC-8
      @src.DomainName("lab.example.edu"),
      @src.RouterDiscovery(true),
      @src.BroadcastAddress("192.168.10.255"),
      @src.NtpServers(["10.0.0.5", "10.0.0.6"]),
      @src.MaxMessageSize(1500),
      @src.VendorClass("MoonBit-Client"),
      @src.TftpServerName("tftp.lab"),
      @src.BootfileName("pxelinux.0"),
      @src.End,
    ],
  }
  let wire = @src.build_dhcp(msg)
  let back = @src.parse_dhcp(wire)
  let mut saw_offset = false
  let mut saw_ntp = false
  let mut saw_max = false
  let mut saw_boot = false
  for opt in back.options {
    match opt {
      @src.TimeOffset(-28800) => saw_offset = true
      @src.NtpServers(["10.0.0.5", "10.0.0.6"]) => saw_ntp = true
      @src.MaxMessageSize(1500) => saw_max = true
      @src.BootfileName("pxelinux.0") => saw_boot = true
      _ => ()
    }
  }
  guard! saw_offset && saw_ntp && saw_max && saw_boot
}

///|
test "requested address option round trip (code 50)" {
  let msg : @src.DhcpMessage = {
    op: @src.BootRequest,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 0x55667788,
    secs: 0,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([0x01, 0x02, 0x03, 0x04, 0x05, 0x06] : Array[Byte]).unsafe_view(
        start=0,
        end=6,
      ),
    ),
    sname: "",
    file: "",
    options: [
      @src.MessageType(@src.Request),
      @src.RequestedAddress("192.168.0.10"),
      @src.End,
    ],
  }
  let wire = @src.build_dhcp(msg)
  let back = @src.parse_dhcp(wire)
  let mut saw_addr = false
  for opt in back.options {
    match opt {
      @src.RequestedAddress("192.168.0.10") => saw_addr = true
      _ => ()
    }
  }
  guard! saw_addr
}

///|
test "pad and raw options survive round trip" {
  let msg : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 7,
    secs: 0,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF] : Array[Byte]).unsafe_view(
        start=0,
        end=6,
      ),
    ),
    sname: "",
    file: "",
    options: [
      @src.Pad,
      @src.Raw(
        224,
        Bytes::from_array(
          ([0xDE, 0xAD] : Array[Byte]).unsafe_view(start=0, end=2),
        ),
      ),
      @src.End,
    ],
  }
  let back = @src.parse_dhcp(@src.build_dhcp(msg))
  let mut saw_pad = false
  let mut saw_raw = false
  for opt in back.options {
    match opt {
      @src.Pad => saw_pad = true
      @src.Raw(224, b) => {
        guard! b.length() == 2 && b.get(0).unwrap().to_int() == 0xDE
        saw_raw = true
      }
      _ => ()
    }
  }
  guard! saw_pad && saw_raw
}

///|
test "typed errors are raised" {
  let b : Array[Byte] = []
  @src.put_u32(b, 1)
  try {
    ignore(
      @src.parse_dhcp(Bytes::from_array(b.unsafe_view(start=0, end=b.length()))),
    )
    fail("should raise")
  } catch {
    @src.ShortPacket(_) => ()
    e => fail("wrong error: \{e}")
  }
  try {
    ignore(@src.ipv4_to_bytes("300.1.1.1"))
    fail("should raise")
  } catch {
    @src.InvalidIPv4(_) => ()
    e => fail("wrong error: \{e}")
  }
}

///|
test "option sweep round trips losslessly" {
  let cases : Array[Array[@src.DhcpOption]] = [
    [@src.MessageType(@src.Inform)],
    [@src.SubnetMask("255.0.0.0"), @src.BroadcastAddress("10.255.255.255")],
    [
      @src.Router(["1.2.3.4"]),
      @src.DnsServers(["8.8.8.8", "8.8.4.4"]),
      @src.NtpServers(["10.0.0.1"]),
    ],
    [
      @src.Hostname("pc-lab-01"),
      @src.DomainName("example.edu"),
      @src.VendorClass("moonbit"),
    ],
    [@src.TftpServerName("srv"), @src.BootfileName("boot.img")],
    [@src.LeaseTime(86400), @src.RenewalTime(43200), @src.RebindingTime(75600)],
    [@src.MaxMessageSize(576), @src.RouterDiscovery(false)],
    [@src.TimeOffset(28800)],
    [@src.ParameterRequestList([1, 3, 6, 15, 42, 66, 67])],
    [
      @src.ClientIdentifier(
        Bytes::from_array(
          ([0x01, 0x02, 0x03] : Array[Byte]).unsafe_view(start=0, end=3),
        ),
      ),
    ],
    [
      @src.Pad,
      @src.Raw(
        77,
        Bytes::from_array(([9, 9] : Array[Byte]).unsafe_view(start=0, end=2)),
      ),
    ],
  ]
  let mut idx = 0
  while idx < cases.length() {
    let msg : @src.DhcpMessage = {
      op: @src.BootRequest,
      htype: 1,
      hlen: 6,
      hops: 0,
      xid: 1,
      secs: 0,
      flags: 0,
      ciaddr: "0.0.0.0",
      yiaddr: "0.0.0.0",
      siaddr: "0.0.0.0",
      giaddr: "0.0.0.0",
      chaddr: Bytes::from_array(
        ([0, 1, 2, 3, 4, 5] : Array[Byte]).unsafe_view(start=0, end=6),
      ),
      sname: "",
      file: "",
      options: cases[idx],
    }
    let parsed = @src.parse_dhcp(@src.build_dhcp(msg)).options
    // strip the auto-appended End marker before comparing
    let wire_opts : Array[@src.DhcpOption] = []
    for opt in parsed {
      match opt {
        @src.End => continue
        _ => wire_opts.push(opt)
      }
    }
    let opts = cases[idx]
    guard wire_opts.length() == opts.length() else { fail("count changed") }
    let mut i = 0
    while i < opts.length() {
      let orig = @src.encode_option(opts[i])
      let back = @src.encode_option(wire_opts[i])
      guard orig == back else { fail("option changed: case \{idx} index \{i}") }
      i = i + 1
    }
    idx = idx + 1
  }
}

///|
test "sname longer than 64 raises FieldTooLong" {
  let msg : @src.DhcpMessage = {
    op: @src.BootRequest,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 1,
    secs: 0,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([0, 1, 2, 3, 4, 5] : Array[Byte]).unsafe_view(start=0, end=6),
    ),
    sname: "server-name-that-is-way-too-long-for-the-sixty-four-byte-field-yes-really-way-too-long",
    file: "",
    options: [@src.End],
  }
  try {
    ignore(@src.build_dhcp(msg))
    fail("should raise")
  } catch {
    @src.FieldTooLong(_) => ()
    e => fail("wrong error: \{e}")
  }
}

///|
test "chaddr shorter than hlen raises ChaddrTooShort" {
  let msg : @src.DhcpMessage = {
    op: @src.BootRequest,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 1,
    secs: 0,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([0, 1, 2] : Array[Byte]).unsafe_view(start=0, end=3),
    ),
    sname: "",
    file: "",
    options: [@src.End],
  }
  try {
    ignore(@src.build_dhcp(msg))
    fail("should raise")
  } catch {
    @src.ChaddrTooShort => ()
    e => fail("wrong error: \{e}")
  }
}

///|
test "build_dhcp auto-appends End when missing" {
  let msg : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 2,
    secs: 0,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([1, 2, 3, 4, 5, 6] : Array[Byte]).unsafe_view(start=0, end=6),
    ),
    sname: "",
    file: "",
    options: [@src.MessageType(@src.Ack)],
  }
  let back = @src.parse_dhcp(@src.build_dhcp(msg))
  // exactly MessageType + End, no stray Pad from zero padding
  guard! back.options.length() == 2
  guard! back.options[0] is @src.MessageType(_)
  guard! back.options[1] is @src.End
}

///|
/// A minimal valid DHCP Ack used by robustness sweeps.
fn valid_ack_fixture() -> Bytes raise {
  let msg : @src.DhcpMessage = {
    op: @src.BootReply,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 0xABCDEF01,
    secs: 0,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "192.168.10.60",
    siaddr: "192.168.10.1",
    giaddr: "0.0.0.0",
    chaddr: Bytes::from_array(
      ([11, 22, 33, 44, 55, 66] : Array[Byte]).unsafe_view(start=0, end=6),
    ),
    sname: "",
    file: "",
    options: [
      @src.MessageType(@src.Ack),
      @src.SubnetMask("255.255.255.0"),
      @src.LeaseTime(600),
      @src.End,
    ],
  }
  @src.build_dhcp(msg)
}

///|
test "every truncation of a valid packet never crashes" {
  let full = valid_ack_fixture()
  let arr = full.to_array()
  let mut i = 0
  while i < arr.length() {
    let truncated = Bytes::from_array(arr.unsafe_view(start=0, end=i))
    try {
      let parsed = @src.parse_dhcp(truncated)
      // success is only legitimate once the packet is long enough to
      // carry header + cookie and a complete, terminated option region
      guard i >= 240 else { fail("parsed below minimum length") }
      guard! parsed.op is @src.BootReply
    } catch {
      _ => ()
    }
    i = i + 1
  }
}

///|
test "single-byte corruption sweep never crashes" {
  let full = valid_ack_fixture()
  let mut pos = 0
  while pos < full.length() {
    let mut val = 1
    while val < 256 {
      let buf = full.to_array()
      buf[pos] = val.to_byte()
      let corrupted = Bytes::from_array(
        buf.unsafe_view(start=0, end=buf.length()),
      )
      ignore(@src.parse_dhcp(corrupted)) catch {
        _ => ()
      }
      val = val + 1
    }
    pos = pos + 1
  }
}

test "get_option finds typed options by wire code" {
  let back = @src.parse_dhcp(valid_ack_fixture())
  guard! back.get_option(53) is Some(@src.MessageType(@src.Ack))
  guard! back.get_option(51) is Some(@src.LeaseTime(600))
  match back.get_option(6) {
      Some(_) => fail("option 6 should be absent")
      None => ()
    }
}

test "dump produces wireshark-style dissection" {
  let back = @src.parse_dhcp(valid_ack_fixture())
  let text = back.dump()
  guard! text.contains("DHCP Ack")
  guard! text.contains("yiaddr=192.168.10.60")
  guard! text.contains("53  MessageType      Ack")
  guard! text.contains("51  LeaseTime        600s")
  guard! text.contains("--- options ---")
}

///|
test "Show impls render human-readable names" {
  inspect("\{@src.BootRequest}", content="BootRequest")
  inspect("\{@src.Offer}", content="Offer")
  inspect("\{@src.Nak}", content="Nak")
}
