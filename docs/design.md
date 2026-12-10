# Design notes

moondhcp is a pure MoonBit implementation of the DHCP wire format
(RFC 2131) and the option table (RFC 2132).

## Module layout

```
src/
  bytes_util.mbt   - little helpers: big-endian u16/u32, dotted IPv4
  message.mbt      - typed DHCP message model and enums
  options.mbt      - DHCP option table (RFC 2132) parse/build
  parse.mbt        - bytes <-> DhcpMessage codec
```

## Wire format (RFC 2131 section 2)

Fixed 236-byte BOOTP header, then the magic cookie `99,130,83,99`
(0x63825363), then TLV options ending with option 255 (End).

## Design decisions

1. Addresses are kept as dotted-quad strings in the model; the codec
   converts to/from the 4-byte wire form. This keeps the public API
   friendly for log/teaching use.
2. Unknown options are preserved as `Raw(code, bytes)` so parse/build
   round-trips do not silently drop data.
3. `Pad` (0) and `End` (255) are modelled as options; building appends
   `End` automatically, parsing stops at it.
4. The test suite uses hand-crafted byte fixtures read against
   Wireshark-style field layout, plus round-trip checks.

## Roadmap

- [x] project skeleton
- [x] byte helpers (u8/u16/u32, dotted IPv4)
- [x] message model + option table
- [x] parser with magic cookie validation
- [x] builder with automatic End option
- [x] round-trip tests
- [ ] mooncakes.io release
