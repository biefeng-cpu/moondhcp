///|
/// Performance benchmarks for the moondhcp codec and the mini-server
/// allocator. Run via: moon run cmd/moondhcp -- bench [samples]
///
/// We measure the full encode->parse round-trip (the hot path used by
/// both the CLI inspector and the daemon) and one full server
/// handle_packet dispatch (Discover -> Offer, including lease lookup).
/// Timing uses the core monotonic clock; we collect per-call microsecond
/// samples and report median/min/max ops-per-second.

///|
fn sample_chaddr() -> Bytes {
  // 6-byte Ethernet MAC, arbitrary values.
  Bytes::from_array([
    byte_of(0x52), byte_of(0x54), byte_of(0x00),
    byte_of(0x12), byte_of(0x34), byte_of(0x56),
  ])
}

///|
fn byte_of(v : Int) -> Byte {
  v.to_byte()
}

///|
fn sample_request(mtype : @src.MsgType) -> Bytes raise {
  let msg : @src.DhcpMessage = {
    op: @src.BootRequest,
    htype: 1,
    hlen: 6,
    hops: 0,
    xid: 0x11223344,
    secs: 3,
    flags: 0,
    ciaddr: "0.0.0.0",
    yiaddr: "0.0.0.0",
    siaddr: "0.0.0.0",
    giaddr: "0.0.0.0",
    chaddr: sample_chaddr(),
    sname: "",
    file: "",
    options: [
      @src.MessageType(mtype),
      @src.ClientIdentifier(sample_chaddr()),
      @src.Hostname("bench-host"),
      @src.ParameterRequestList([1, 3, 6, 15, 51, 54]),
      @src.End,
    ],
  }
  @src.build_dhcp(msg)
}

///|
/// Measure `f` by running `iters` warm-up + `iters` sampled iterations,
/// returning per-iteration microseconds.
fn measure(f : () -> Unit, iters : Int) -> Array[Double] {
  // Warm-up (JIT / cache effects).
  for _ in 0..<2000 {
    f()
  }
  let samples : Array[Double] = []
  for _ in 0..<iters {
    let t0 = @bench.monotonic_clock_start()
    f()
    let us = @bench.monotonic_clock_end(t0)
    samples.push(us)
  }
  samples.sort()
  samples
}

///|
fn report(name : String, extra : String, samples : Array[Double]) -> String {
  let n = samples.length()
  let median = if n > 0 { samples[n / 2] } else { 0.0 }
  let min = if n > 0 { samples[0] } else { 0.0 }
  let max = if n > 0 { samples[n - 1] } else { 0.0 }
  let ops = if median > 0.0 { 1.0 / (median / 1_000_000.0) } else { 0.0 }
  "\{name}: median=\{format_us(median)}  min=\{format_us(min)}  max=\{format_us(max)}  ~\{format_ops(ops)} ops/sec  (\{n} samples)\{extra}"
}

///|
/// Benchmark the encode->parse round-trip.
pub fn roundtrip_report(iters : Int) -> String raise {
  let wire = sample_request(@src.Discover)
  let samples = measure(
    () => {
      try {
        ignore(@src.parse_dhcp(wire))
      } catch {
        _ => ()
      }
    },
    iters,
  )
  report(
    "encode->parse roundtrip",
    "  wire_size=\{wire.length()} bytes",
    samples,
  )
}

///|
/// Benchmark the full server dispatch: parse a Discover, run the
/// allocator, encode the Offer. A fresh server per iteration keeps
/// first-fit allocation cost representative.
pub fn server_dispatch_report(iters : Int) -> String raise {
  let discover = sample_request(@src.Discover)
  let samples = measure(
    () => {
      let srv = @server.DhcpServer::new()
      try {
        ignore(srv.handle_packet(discover))
      } catch {
        _ => ()
      }
    },
    iters,
  )
  report("server dispatch (Discover->Offer, fresh server)", "", samples)
}

///|
fn format_us(v : Double) -> String {
  if v >= 1000.0 {
    let ms = v / 1000.0
    "\{ms.to_string()}ms"
  } else {
    "\{v.to_string()}us"
  }
}

///|
fn format_ops(v : Double) -> String {
  v.to_int().to_string()
}
