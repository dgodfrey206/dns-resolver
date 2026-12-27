# DNS Resolver
Recurisve DNS resolver with TTL-aware caching, TCP fallback and QNAME Minimization.

## Quickstart

### Run with Docker
```bash
# Run on port 5353 (for testing without root/port conflicts)
docker run -d --name dns-resolver -p 5353:53/udp -p 5353:53/tcp <your-username>/dns-resolver:latest

# Test it
dig @127.0.0.1 -p 5353 example.com
```

### Run Standalone Linux Binary
Download `resolver-linux-amd64` from the [Releases](../../releases) page:
```bash
chmod +x resolver-linux-amd64
./resolver-linux-amd64 5053
```
