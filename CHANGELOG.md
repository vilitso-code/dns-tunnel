# Changelog

All notable changes to this project are documented here. The format is loosely
based on [Keep a Changelog](https://keepachangelog.com/).

## [1.0.0] - 2026-06-30

Initial public release.

### Server (`server/dns_server.py`)
- Split-horizon resolver: authoritative for one wildcard zone (the configured
  domain and all subdomains), forwards every other query to a configured
  upstream resolver.
- Per-query logging of both local and forwarded queries (type, full QNAME,
  client, UDP/TCP).
- Triggered capture: a `start.<domain>` query opens a per-session capture file
  and an `end.<domain>` query closes it; base32 data labels of the form
  `<seqhex>.<chunk>.<domain>` are reassembled and decoded to the original
  bytes on close.
- Retransmitted start/end markers are de-duplicated within a debounce window
  (`CAPTURE_DEBOUNCE`), so a duplicated marker can't split one run into an
  orphan file plus the real capture.
- An unwritable capture directory disables capture with a single warning
  instead of raising on every query; DNS resolution continues.

### Client (`client/dns_test_client.py`)
- Raw DNS query builder and response parser using only the Python standard
  library — no resolver library, OS resolver, or platform DLL — so it runs
  identically on Windows, Linux and macOS.
- Single-query mode (A, TXT, AAAA, CNAME, NS, MX, ...) over UDP or TCP, with
  optional hex dump of the wire bytes.
- Tunnel mode: base32-encode a string or file payload, chunk it into subdomain
  labels, and send one query per chunk.
- `--bracket` sends capture markers around a tunnel run and paces the end
  marker (`--settle`) so trailing chunks land first.

### Deployment
- Hardened, unprivileged systemd unit (`CAP_NET_BIND_SERVICE`, `StateDirectory`,
  `ProtectSystem=strict`).
- One-shot installer for a Debian/Ubuntu LXC or VM.
- Docker image and Compose file with a persistent capture volume.

### Tooling
- End-to-end smoke test (`tests/smoke_test.py`) that boots the server and
  verifies a bracketed capture reassembles correctly.
- GitHub Actions CI: flake8 lint plus the smoke test on Python 3.9 and 3.12.
- Released into the public domain under The Unlicense.
