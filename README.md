# moondhcp

DHCP (RFC 2131/2132) packet codec and utilities for MoonBit.

Pure MoonBit implementation of the DHCP wire format: parse BOOTP/DHCP
messages from bytes, build them from a typed model, and work with the
option table (RFC 2132). No FFI, no runtime network dependency — the
codec is fully testable offline.

## Features (planned)

- Parse and build DHCP messages (op, xid, addresses, chaddr, sname, file)
- Magic cookie validation (0x63825363)
- Common RFC 2132 options: message type, subnet mask, router, DNS,
  lease time, renewal/rebinding timers, client identifier, hostname,
  parameter request list, vendor-specific, raw fallback
- Round-trip property tests (build -> parse -> build)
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

Errors raise typed `DhcpError` variants (`ShortPacket`, `InvalidOp`, `BadCookie`,
`Truncated`, `InvalidIPv4`, `FieldTooLong`, `ChaddrTooShort`, `OutOfRange`) with
positional detail, e.g.
`"option 53 payload truncated at 244"`.

## Status

Work in progress. See [docs/design.md](docs/design.md) for the roadmap.

## License

MIT
