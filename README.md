# moondhcp

[![CI](https://github.com/biefeng-cpu/moondhcp/actions/workflows/ci.yml/badge.svg)](https://github.com/biefeng-cpu/moondhcp/actions/workflows/ci.yml)

DHCP (RFC 2131/2132) packet codec and utilities for MoonBit.

Pure MoonBit implementation of the DHCP wire format: parse BOOTP/DHCP
messages from bytes, build them from a typed model, and work with the
option table (RFC 2132). No FFI, no runtime network dependency — the
codec is fully testable offline.

## Features

- Parse and build DHCP messages (op, xid, addresses, chaddr, sname, file)
- Magic cookie validation (0x63825363)
- 23 typed RFC 2132 options: message type, subnet mask, time offset,
  router, DNS, domain name, router discovery, broadcast address, NTP,
  lease time, renewal/rebinding timers, max message size, vendor class,
  client identifier, TFTP server, bootfile name, plus a lossless Raw
  fallback for anything unknown
- Typed errors (`DhcpError` suberror) instead of string matching
- Round-trip property tests (build -> parse -> encode identity)
- Designed for teaching: each RFC field maps 1:1 to the source layout

## Usage

```moonbit
// Build a DHCP Offer reply
let msg : @moondhcp.DhcpMessage = {
  op: @moondhcp.BootReply,
  htype: 1, hlen: 6, hops: 0,
  xid: 0xCAFEBABE, secs: 0, flags: 0,
  ciaddr: "0.0.0.0",
  yiaddr: "192.168.10.50",   // leased address
  siaddr: "192.168.10.1",
  giaddr: "0.0.0.0",
  chaddr: client_mac_bytes,
  sname: "", file: "",
  options: [
    MessageType(Offer),
    ServerIdentifier("192.168.10.1"),
    SubnetMask("255.255.255.0"),
    Router(["192.168.10.1"]),
    LeaseTime(3600),
    End,
  ],
}
let wire : Bytes = @moondhcp.build_dhcp(msg)

// Parse an incoming DHCP packet back into a typed model
let msg : DhcpMessage = @moondhcp.parse_dhcp(wire)
```

`build_dhcp` always terminates the option region with End (255) and pads
zeros up to the 300-byte minimum frame, so the output is always a
well-formed packet.

Errors raise typed `DhcpError` variants (`ShortPacket`, `InvalidOp`, `BadCookie`,
`Truncated`, `InvalidIPv4`, `FieldTooLong`, `ChaddrTooShort`, `OutOfRange`) with
positional detail, e.g.
`"option 53 payload truncated at 244"`.

## Teaching lab: follow one DHCP exchange byte by byte

The classic DORA exchange (Discover → Offer → Request → Ack) is the
first lab in most networking courses. With moondhcp, students can
construct each message as bytes, and dissect the server's reply:

```moonbit
// 1. Client: build the Discover broadcast
let discover : @moondhcp.DhcpMessage = {
  op: @moondhcp.BootRequest,
  htype: 1,              // Ethernet
  hlen: 6,               // MAC address length
  hops: 0,
  xid: 0x12345678,       // transaction id, echoed by every reply
  secs: 0, flags: 0x8000,// broadcast flag
  ciaddr: "0.0.0.0", yiaddr: "0.0.0.0",
  siaddr: "0.0.0.0", giaddr: "0.0.0.0",
  chaddr: mac_bytes,     // client MAC, 6 bytes
  sname: "", file: "",
  options: [
    MessageType(Discover),
    ParameterRequestList([1, 3, 6]),  // ask for mask, router, DNS
    End,
  ],
}
let wire : Bytes = @moondhcp.build_dhcp(discover)

// 2. Server: dissect what came back (e.g. captured in Wireshark)
let offer : @moondhcp.DhcpMessage = @moondhcp.parse_dhcp(captured_bytes)
// offer.yiaddr    -> "192.168.10.50"  the address being offered
// offer.xid       -> 0x12345678       matches our Discover
for opt in offer.options {
  match opt {
    LeaseTime(sec)   -> println("lease: \{sec}s")
    SubnetMask(mask) -> println("mask: \{mask}")
    _                -> continue
  }
}
```

Because the wire format is exposed byte by byte, a student can flip one
byte (say, the magic cookie at offset 236) and watch `parse_dhcp` reject
it with `BadCookie` — protocol structure becomes something you can
touch, not just memorize.

## Status

Core codec is complete and covered by tests (`moon test` all green).
See [docs/design.md](docs/design.md) for the design notes and roadmap.

## License

MIT
