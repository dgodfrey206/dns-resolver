# DNS Resolver
Recursive DNS resolver with TTL-aware caching, TCP fallback and QNAME Minimization.

## Quickstart

### Run with Docker
```bash
# Run on port 5353 (for testing without root/port conflicts)
docker run -d --name dns-resolver -p 5053:53/udp -p 5053:53/tcp davidg206/dns-resolver:latest

# Test it
dig @127.0.0.1 -p 5053 example.com
```

### Run Standalone Linux Binary
Download `resolver-linux-amd64` from the [Releases](../../releases) page:
```bash
chmod +x resolver-linux-amd64
./resolver-linux-amd64 5053
```

### References:

- https://learn.microsoft.com/en-us/windows-server/networking/dns/message-formats

- https://www.rfc-editor.org/info/rfc1035/#section-7.2

- https://www.rfc-editor.org/info/rfc1034/#section-3.6.2

- https://courses.cs.duke.edu/fall16/compsci356/DNS/DNS-primer.pdf

- https://stackoverflow.com/questions/32803756/accepting-ipv4-and-ipv6-connections-on-a-single-port-using-boost-asio

- “Are you ready for IPv6?” - Chris Kohlhoff

- https://en.wikipedia.org/wiki/List_of_DNS_record_types
