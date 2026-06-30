# dns-tunnel

A tiny split-horizon DNS server and a dependency-free raw DNS client for
**testing DNS-tunnelling detection in a lab you control**. The server answers
authoritatively for one domain (and every subdomain of it), forwards everything
else to a real resolver, logs every query, and can capture and reassemble a
tunnelled payload bracketed by marker queries. The client builds DNS packets
byte-by-byte, so it needs no resolver library and behaves identically on
Windows, Linux and macOS.

> **Lab use only.** This is instrumentation for DNS-tunnelling research and
> detection testing on infrastructure you own and are authorised to test. Don't
> point it at networks or domains you don't control. See
> [Security & responsible use](#security--responsible-use).

## Features

- **Split-horizon resolver** — authoritative (wildcard) for one configured
  zone; transparent forwarder for everything else.
- **Full query logging** — every local and forwarded query, with the complete
  QNAME where tunnelled payloads live.
- **Triggered capture** — bracket a session with `start.<domain>` /
  `end.<domain>` queries; the server writes a per-session log and reassembles
  the base32 payload back into the original bytes.
- **Robust under UDP** — retransmitted markers are de-duplicated; an unwritable
  capture directory disables capture with a warning instead of crashing; missing
  chunks from packet loss are detected and reported before reassembly is
  attempted.
- **Large-payload support** — configurable UDP receive buffer (`--udp-buffer`,
  default 4 MiB); client retries failed chunks automatically (`--retries`,
  default 2); warns when a large run goes over UDP without a delay.
- **Raw DNS client** — pure Python standard library: no `dig`, no `nslookup`,
  no resolver DLL. Single-query and tunnel modes, UDP and TCP, hex dumps.
- **Easy deploy** — hardened systemd unit + installer for a Proxmox LXC/VM, or
  a Docker image with a persistent capture volume.

## How it works

```
            ┌────────────────────────── dns-tunnel server ─────────────────────────┐
 client ──▶ │  query in zone?  ── yes ──▶ answer locally (A/TXT) + log + capture     │
 (any       │                   ── no  ──▶ forward to upstream resolver + log         │
 resolver)  └───────────────────────────────────────────────────────────────────────┘
```

A tunnelling client encodes data into the left-most labels of a name in the
zone (`<seqhex>.<base32chunk>.tunnel.example`). Because the server matches on
the zone suffix, every encoded name resolves and is logged. Bracket the run
with marker queries and the server reassembles the chunks into the original
payload on close.

## Repository layout

```
dns-tunnel/
├── server/dns_server.py        # the split-horizon server (needs dnslib)
├── client/dns_test_client.py   # raw DNS test client (stdlib only)
├── deploy/
│   ├── install.sh              # systemd installer for an LXC/VM
│   ├── dns-tunnel.service      # hardened, unprivileged systemd unit
│   └── dns-tunnel.env.example  # configuration template
├── tests/smoke_test.py         # end-to-end boot + capture + verify
├── .github/workflows/ci.yml    # lint + smoke test on push/PR
├── Dockerfile
├── docker-compose.yml
├── requirements.txt            # dnslib (server only; client has no deps)
├── CHANGELOG.md
└── LICENSE
```

## Requirements

- **Server:** Python 3.8+ and [`dnslib`](https://pypi.org/project/dnslib/)
  (`pip install -r requirements.txt`), or Docker.
- **Client:** Python 3.8+ only — no third-party packages.

## Deploy the server

### Proxmox LXC + systemd (recommended)

Create a small Debian container on the Proxmox node (adjust storage, bridge and
IP for your network), then run the installer inside it.

```bash
# On the Proxmox node: list available templates and download one
pveam update
pveam available --section system | grep debian
pveam download local debian-12-standard_<version>_amd64.tar.zst

pct create 153 local:vztmpl/debian-12-standard_<version>_amd64.tar.zst \
  --hostname dns-tunnel \
  --cores 1 --memory 256 --swap 256 \
  --net0 name=eth0,bridge=vmbr0,ip=10.0.0.53/24,gw=10.0.0.1 \
  --rootfs local-lvm:2 --unprivileged 1 --features nesting=1 --onboot 1
pct start 153

# Push the repo in and install
pct exec 153 -- mkdir -p /root/dns-tunnel
tar -C . -czf - server deploy requirements.txt | pct exec 153 -- tar -C /root/dns-tunnel -xzf -
pct exec 153 -- bash /root/dns-tunnel/deploy/install.sh

# Configure and (re)start
pct exec 153 -- nano /etc/dns-tunnel.env       # set TUNNEL_DOMAIN + UPSTREAM_DNS
pct exec 153 -- systemctl restart dns-tunnel
pct exec 153 -- journalctl -u dns-tunnel -f
```

The container now serves DNS on its IP, port 53. The installer creates an
unprivileged `dnstunnel` user; the unit binds port 53 via
`CAP_NET_BIND_SERVICE` and writes captures to `/var/lib/dns-tunnel/captures`.

### Docker

```bash
docker compose up -d --build
docker compose logs -f
```

Edit the `environment:` block in `docker-compose.yml` for your settings.
Captures persist in `./captures` on the host via the bind mount. If the host
runs `systemd-resolved` and already holds port 53, set `DNSStubListener=no` in
`/etc/systemd/resolved.conf` (and restart it) or map a different host port.

## Configuration

All settings are environment variables (server CLI flags of the same name also
work; run `python server/dns_server.py --help`).

| Variable | Default | Meaning |
|----------|---------|---------|
| `TUNNEL_DOMAIN`    | `tunnel.example` | domain answered locally (+ all subdomains) |
| `ANSWER_IP`        | `10.0.0.53`      | A record returned for the zone |
| `ANSWER_TXT`       | `dns-tunnel-test`| TXT record returned for the zone |
| `UPSTREAM_DNS`     | `1.1.1.1`        | resolver that all other queries are forwarded to |
| `UPSTREAM_PORT`    | `53`             | |
| `UPSTREAM_TIMEOUT` | `5`              | forward timeout (seconds) |
| `LISTEN_ADDR`      | `0.0.0.0`        | bind address |
| `LISTEN_PORT`      | `53`             | bind port |
| `CAPTURE_DIR`      | `./captures`     | where session files are written |
| `CAPTURE_START`    | `start`          | left-most label that opens a capture |
| `CAPTURE_END`      | `end`            | left-most label that closes a capture |
| `CAPTURE_DECODE`   | `1`              | reassemble/base32-decode captured chunks |
| `CAPTURE_DEBOUNCE` | `2`              | ignore repeat markers within N seconds |
| `UDP_BUFFER`       | `4194304`        | UDP socket receive buffer in bytes (4 MiB); raise if chunks are dropped under multi-client load — see [Large payload captures](#large-payload-captures) |

### Choosing a domain

Pick a name you control, or a reserved label such as `.example` for a
self-contained lab. **Avoid a `.local` suffix:** most operating systems resolve
`.local` via multicast DNS rather than unicast, so those queries never reach
this server (a `dig @server name.local` still works because it forces unicast,
but ordinary application/OS lookups won't). Shorter base domains leave more
room for payload in each tunnel query.

## Use the client

Run from a test host pointed at the server's IP. No installation needed beyond
Python 3.

```bash
# Single query — forwarded upstream by the server
python client/dns_test_client.py --server 10.0.0.53 example.com A

# Single query — answered by the local zone, over TCP, with a hex dump
python client/dns_test_client.py --server 10.0.0.53 --tcp -v foo.tunnel.example TXT

# Tunnel a string payload (one query per base32 chunk)
python client/dns_test_client.py --server 10.0.0.53 --tunnel \
    --domain tunnel.example --data "secret data" --type A

# Tunnel a file, paced
python client/dns_test_client.py --server 10.0.0.53 --tunnel \
    --domain tunnel.example --file payload.bin --type TXT --delay 0.1
```

See `python client/dns_test_client.py --help` for all options.

## Triggered capture

Bracket a tunnel run with marker queries and the server records one
self-contained session, then reassembles the payload:

```bash
python client/dns_test_client.py --server 10.0.0.53 --tunnel \
    --domain tunnel.example --data "exfiltrate me over dns" --bracket
```

`--bracket` sends `start.<domain>` before the first chunk and `end.<domain>`
after the last (after a short `--settle` pause so trailing chunks land first).
On the server you get a finished capture, for example:

```
# capture started 2026-06-30T11:17:59 by 10.0.0.42
2026-06-30T11:17:59   LOCAL  A   0.orsxg5bamv4gm2lmorzgc5djn5xa.tunnel.example
...
# capture ended 2026-06-30T11:17:59 by 10.0.0.42 (1 queries logged)
# reassembled 22 byte(s) from 1 chunk(s) -> .../capture-20260630-111759.bin
# decoded text: exfiltrate me over dns
```

You can also send the markers by hand (e.g. to bracket another tool's traffic):

```bash
python client/dns_test_client.py --server 10.0.0.53 start.tunnel.example A
# ...run your other tunnelling tool...
python client/dns_test_client.py --server 10.0.0.53 end.tunnel.example A
```

### Large payload captures

For payloads above a few hundred KB (thousands of chunks) there are two
reliable transport options:

```bash
# TCP — ordered, reliable, no drops; recommended for large payloads
python client/dns_test_client.py --server 10.0.0.53 --tunnel \
    --domain tunnel.example --file big.bin --bracket --tcp

# UDP with pacing — add a small inter-query delay to stay within server throughput
python client/dns_test_client.py --server 10.0.0.53 --tunnel \
    --domain tunnel.example --file big.bin --bracket --delay 0.005
```

The client warns automatically when a run exceeds 2 000 chunks over UDP without
`--delay`. Failed chunks are retried up to `--retries` times (default 2) with
linear back-off before being counted as lost.

**How the UDP receive buffer works.** The OS kernel maintains a FIFO queue of
received UDP packets. When that queue is full it **drops new arrivals** (it
never evicts old ones). The buffer is *not* a limit on total transfer size — it
is only a limit on how many bytes can be in transit at one moment. For a
single-client sequential run (send, wait for response, send next) at most one
packet is ever queued, so the buffer size does not affect correctness. Buffer
pressure only builds under concurrent clients or parallel sends.

`--delay` does **not** reduce buffer pressure in sequential mode. It throttles
overall throughput and gives the server longer gaps between packets, but has no
effect on how many packets sit in the kernel queue at any instant.

If you are running multiple simultaneous clients and see the server log
`reassembly aborted: N chunk(s) missing`, raise the buffer:

```bash
# Raise the kernel ceiling first (Linux), then set the application buffer
sysctl -w net.core.rmem_max=16777216
# Then restart the server with a larger buffer
TUNNEL_DNS_ARGS="--udp-buffer 16777216" systemctl restart dns-tunnel
# or via the env file:
echo "UDP_BUFFER=16777216" >> /etc/dns-tunnel.env && systemctl restart dns-tunnel
```

The server logs the actual buffer size granted by the kernel at startup:
```
INFO  UDP recv buffer: 8388608 bytes (was 212992, requested 4194304)
```
(Linux doubles the requested value internally; the logged figure is what the
kernel actually allocated.)

### Where captures go and how to retrieve them

- **systemd:** `/var/lib/dns-tunnel/captures/` on the container/host filesystem.
  From a Proxmox node: `pct exec 153 -- ls -lt /var/lib/dns-tunnel/captures`
  and `pct pull 153 /var/lib/dns-tunnel/captures/<file> ./`.
- **Docker:** `./captures/` next to `docker-compose.yml` (host bind mount). If
  you removed the volume, copy from inside the container with
  `docker cp dns-tunnel:/captures ./captures`.
- **Directly:** captures appear only after a session is triggered; until then
  the directory may not exist.

Each session writes `capture-<timestamp>.log` (per-query log plus a reassembly
summary) and, when decoding is on, `capture-<timestamp>.bin` (the recovered
payload).

## Observability

```bash
# follow every query live (start/end events are annotated)
journalctl -u dns-tunnel -f
docker compose logs -f          # Docker

# ground truth on the wire
tcpdump -i any -n -l port 53
```

## Troubleshooting

- **Timeouts for the tunnel name but `google.com` resolves fine.** The two
  names take different paths. A `.local` zone is intercepted by multicast DNS;
  a VPN/split-DNS setup may send the zone to a different resolver; or the reply
  takes an asymmetric return path that the client's stub resolver drops. Force
  a unicast query (`dig @server name`) and compare against ordinary resolution
  to localise it; a simultaneous `tcpdump` on client and server shows whether
  the reply leaves the server and from which source IP.
- **`Read-only file system: './captures'` (systemd).** `CAPTURE_DIR` must be an
  absolute path under `/var/lib/dns-tunnel`, and the unit must include
  `StateDirectory=dns-tunnel`. Recent builds disable capture with a warning
  rather than crashing; fix the path/permissions and restart.
- **No capture files.** Captures exist only between a `start` and `end` marker.
  Run a `--bracket` test (or send the markers manually) to create the first one.
- **`.log` exists but no `.bin` / "reassembly aborted: N chunk(s) missing".**
  The server detected gaps in the chunk sequence numbers — some UDP packets were
  dropped before they could be processed. Open the `.log` to see which chunks
  are missing. Fix: use `--tcp` for reliable delivery, or add `--delay 0.005`
  to rate-limit the client. The client retries each failed chunk up to
  `--retries` times (default 2) but can only retry chunks that the network
  reports as failed — silently dropped UDP packets are invisible to it.
- **Port 53 already in use.** Another resolver (`systemd-resolved`, `dnsmasq`)
  holds it. Free it or choose another `LISTEN_PORT`.

## Security & responsible use

DNS tunnelling is a real data-exfiltration and command-and-control technique;
this project exists to help you **detect and test against it** in a controlled
lab. Use it only on networks and domains you own or are explicitly authorised
to test. Delegating a real registered domain to this server (via an `NS`
record) should only be done on infrastructure you control. The split-horizon
forwarder sends all non-zone queries to your configured upstream in cleartext —
appropriate for a lab, not a substitute for a hardened production resolver.

## Development

Run the end-to-end smoke test locally (boots the server on a non-privileged
port, runs one bracketed capture, and checks the payload reassembles):

```bash
pip install -r requirements.txt
python tests/smoke_test.py
```

CI (`.github/workflows/ci.yml`) runs `flake8` and the smoke test on Python 3.9
and 3.12 for every push and pull request.

## License

Released into the public domain under [The Unlicense](LICENSE) — use it for
anything, no attribution required.
