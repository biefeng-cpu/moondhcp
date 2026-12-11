///|
/// moondhcp CLI — dissect DHCP packets captured by eNSP/Wireshark.
///
/// Usage: moon run cmd/moondhcp -- <capture.pcap>
async fn main {
  let args = @env.args()
  if args.length() >= 2 && args[1] == "bench" {
    let count = if args.length() >= 3 {
      match (try {
        Ok(@string.parse_int(args[2]))
      } catch {
        _ => Err("bad int")
      }) {
        Ok(n) if n > 0 => n
        _ => 10
      }
    } else {
      10
    }
    println(@bench.roundtrip_report(count))
    println(@bench.server_dispatch_report(count))
    return
  }
  guard args.length() >= 2 else {
    println("usage: moon run cmd/moondhcp -- <capture.pcap>")
    println("       moon run cmd/moondhcp -- bench [samples]")
    return
  }
  let path = args[1]
  let data = @fs.read_binary(path)
  let result = try {
    Ok(@pcap.extract_dhcp_with_time(data))
  } catch {
    e => Err(e)
  }
  let hits = match result {
    Ok(h) => h
    Err(@pcap.BadFormat(msg)) => {
      println("cannot read \{path}: \{msg}")
      return
    }
    Err(@pcap.TooShort(msg)) => {
      println("cannot read \{path}: \{msg}")
      return
    }
    Err(_) => {
      println("cannot read \{path}")
      return
    }
  }
  if hits.length() == 0 {
    println("no DHCP packets found in \{path}")
    return
  }
  println("found \{hits.length()} DHCP packet(s) in \{path}\n")
  let mut i = 0
  while i < hits.length() {
    let (hdr, dg) = hits[i]
    println("===== frame \{i + 1}  t=\{hdr.ts_sec}.\{hdr.ts_frac}  \{dg.src_ip}:\{dg.src_port} -> \{dg.dst_ip}:\{dg.dst_port} =====")
    let result = try {
      Ok(@src.parse_dhcp(dg.payload))
    } catch {
      e => Err(e)
    }
    match result {
      Ok(msg) => println(msg.dump())
      Err(e) => println("malformed DHCP payload: \{e}")
    }
    i = i + 1
  }
}
