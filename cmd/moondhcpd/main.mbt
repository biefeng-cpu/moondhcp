///|
/// moondhcpd — mini DHCP server for teaching labs (eNSP/Wireshark).
///
/// Usage:
///   moon run cmd/moondhcpd --target native -- [--port 1067] [--server-id a.b.c.d]
///       [--netmask m] [--router r] [--start-offset n] [--size n] [--lease secs]
///
/// Port 67 requires administrator/root privileges; the default 1067 is
/// meant for local two-process experiments and for the interop tests.
/// Point clients (or the interop test client) at this port explicitly.

///|
fn arg_int(s : String) -> Int32? {
  try {
    Some(@string.parse_int(s))
  } catch {
    _ => None
  }
}

///|
async fn main {
  let args = @env.args()
  let mut port : UInt16 = 1067
  let mut server_id = "192.168.10.1"
  let mut netmask = "255.255.255.0"
  let mut router = "192.168.10.1"
  let mut start : UInt32 = 100
  let mut size = 50
  let mut lease = 3600
  let mut i = 0
  while i < args.length() {
    let a = args[i]
    if a == "--port" && i + 1 < args.length() {
      i += 1
      match arg_int(args[i]) {
        Some(n) => port = n.to_uint16()
        None => println("bad --port value")
      }
    } else if a == "--server-id" && i + 1 < args.length() {
      i += 1
      server_id = args[i]
    } else if a == "--netmask" && i + 1 < args.length() {
      i += 1
      netmask = args[i]
    } else if a == "--router" && i + 1 < args.length() {
      i += 1
      router = args[i]
    } else if a == "--lease" && i + 1 < args.length() {
      i += 1
      match arg_int(args[i]) {
        Some(n) => lease = n
        None => println("bad --lease value")
      }
    } else if a == "--size" && i + 1 < args.length() {
      i += 1
      match arg_int(args[i]) {
        Some(n) => size = n
        None => println("bad --size value")
      }
    } else if a == "--start-offset" && i + 1 < args.length() {
      i += 1
      match arg_int(args[i]) {
        Some(n) => start = n.reinterpret_as_uint()
        None => println("bad --start-offset value")
      }
    }
    i += 1
  }
  // Derive the pool base from the server id's first three octets.
  let parts : Array[StringView] = server_id.split(".").collect()
  guard parts.length() == 4 else {
    println("bad --server-id, expected a.b.c.d")
    return
  }
  let mut base : UInt32 = 0
  for j in 0..<3 {
    match arg_int(parts[j].to_owned()) {
      Some(n) => base = (base << 8) | n.reinterpret_as_uint()
      None => {
        println("bad --server-id octet")
        return
      }
    }
  }
  // base currently holds the first three octets; shift into place so
  // the fourth octet comes from --start-offset.
  let pool_base = (base << 8) + start
  let srv = @server.DhcpServer::new(
    server_id~,
    netmask~,
    router~,
    lease_time=lease,
    range_start=pool_base,
    range_size=size,
  )
  let addr = @socket.Addr::parse("0.0.0.0:\{port}")
  let sock = @socket.UdpServer::UdpServer(addr)
  println(
    "moondhcpd listening on 0.0.0.0:\{port}  server-id=\{server_id}  pool=\{@server.u32_ip(pool_base)} +\{size} addrs  lease=\{lease}s",
  )
  let mut seq = 0
  while true {
    // Windows UDP sockets raise WSAECONNRESET (10054) on recv after an
    // ICMP port-unreachable from any earlier reply. A teaching daemon
    // must survive that: isolate network errors per packet and keep
    // serving. This was caught by the port-67 live test: a daemon bound
    // to the real DHCP port receives stray ICMP from LAN gear and died
    // on the next recv when this guard was absent.
    let received : (Bytes, @socket.Addr) = match (try {
      Ok(sock.recv(max_len=1500))
    } catch {
      e => Err(e)
    }) {
      Ok(pair) => pair
      Err(e) => {
        println("[\{seq}] network error on recv (suppressed): \{e}")
        continue
      }
    }
    let (data, from) = received
    seq += 1
    let result = try {
      Ok(srv.handle_packet(data))
    } catch {
      e => Err(e)
    }
    match result {
      Ok(Some(reply)) => {
        match (try {
          Ok(sock.send(reply, from))
        } catch {
          e => Err(e)
        }) {
          Ok(_) => println("[\{seq}] \{from.to_string()} -> replied \{reply.length()} bytes")
          Err(e) => println("[\{seq}] network error on send (suppressed): \{e}")
        }
      }
      Ok(None) =>
        println(
          "[\{seq}] \{from.to_string()} -> no reply needed (release/decline/other)",
        )
      Err(e) => println("[\{seq}] \{from.to_string()} -> malformed: \{e}")
    }
  }
}
