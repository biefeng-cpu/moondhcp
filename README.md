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

## Status

Work in progress. See [docs/design.md](docs/design.md) for the roadmap.

## License

MIT
