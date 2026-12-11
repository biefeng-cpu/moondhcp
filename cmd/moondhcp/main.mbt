///|
/// moondhcp CLI — dissect DHCP packets captured by eNSP/Wireshark.
///
/// Usage: moon run cmd/moondhcp -- <capture.pcap>
async fn main {
  let args = @env.args()
  guard args.length() >= 2 else {
    println("usage: moon run cmd/moondhcp -- <capture.pcap>")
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
