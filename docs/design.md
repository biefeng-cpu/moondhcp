# Design notes

moondhcp is a pure MoonBit implementation of the DHCP wire format
(RFC 2131) and the option table (RFC 2132), plus a pcap capture
parsing package and a native CLI inspector.

## Module layout

```
src/
  bytes_util.mbt   - little helpers: big-endian u16/u32, dotted IPv4
  message.mbt      - typed DHCP message model and enums
  options.mbt      - DHCP option table (RFC 2132) parse/build
  parse.mbt        - bytes <-> DhcpMessage codec
  query.mbt        - option lookup + Wireshark-style dump()
pcap/
  pcap.mbt         - libpcap file parser, Ethernet/IPv4/UDP decapsulation
cmd/moondhcp/      - native CLI: dissect DHCP frames in a .pcap file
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
5. The pcap package is self-contained (own byte helpers, no dependency
   on `src`) so a student can read it standalone before touching the
   DHCP codec. It accepts all four libpcap magic variants (LE/BE,
   microsecond/nanosecond), skips non-Ethernet/non-UDP frames
   (ARP, junk) instead of failing, and clamps a truncated trailing
   record the way libpcap readers do.
6. Everything runs on the native target only where it must
   (`cmd/moondhcp` uses `async/fs` + command-line args); the codec and
   pcap packages themselves are target-independent and tested on all
   backends.
7. Real-capture validation: the `captures/` directory holds the
   official real-capture regression corpus (see ACCEPTANCE.md for the
   full matrix); `dhcp_real.pcap` (also `captures/dhcp_dora.pcap`) is the official Wireshark
   project test capture (a complete 2004 DORA exchange). The CLI
   dissects all four frames; parsing it is what revealed the missing
   typed option 50 (RequestedIPAddress), now covered by a regression
   test.

## Roadmap

- [x] project skeleton
- [x] byte helpers (u8/u16/u32, dotted IPv4)
- [x] message model + option table (24 typed options)
- [x] parser with magic cookie validation
- [x] builder with automatic End option
- [x] round-trip tests
- [x] mooncakes.io release (biefeng-cpu/moondhcp@0.1.1)
- [x] pcap capture parser (all magic variants, dirty-frame tolerant)
- [x] CLI inspector with real-capture validation
- [x] mini DHCP server (async UDP, MOONBITLANG/async socket): pure-logic allocator
      with unit tests + real UDP interop validated (see CHANGELOG)
- [x] performance benchmark (encode->parse roundtrip ~100k ops/sec, server dispatch ~16k ops/sec on native debug build; `moondhcp bench`)
