#!/usr/bin/env python3
"""dns-tunnel -- split-horizon DNS server for DNS-tunnelling lab testing.

Part of the dns-tunnel project. Intended for use in a lab you own and are
authorised to test. See the README for deployment and the companion raw DNS
client (client/dns_test_client.py).

Behaviour:
  * Answers authoritatively for ONE configured domain and every subdomain of it
    (wildcard) -- this is what lets encoded labels like
    <base32-payload>.tunnel.example resolve.
  * Forwards every other query unchanged to a configured upstream resolver.
  * Logs every query (full QNAME + type + client) so you can inspect the data
    that a tunnelling client encodes into subdomain labels / TXT records.
  * Triggered capture: a "start" marker query opens a per-session capture file;
    every subsequent query is appended to it until an "end" marker query closes
    it. On close, base32 data labels are reassembled back into the original
    bytes. Markers are single labels inside the zone, e.g.
    start.tunnel.example / end.tunnel.example
    If chunk sequence numbers have gaps (UDP packet loss), reassembly is aborted
    and a diagnostic line is written to the .log instead of producing a .bin.
    Use the client's --tcp flag or --delay for large payloads over UDP.

Configuration is via CLI flags or environment variables (flags win).

    TUNNEL_DOMAIN     domain to answer locally        (default tunnel.example)
    ANSWER_IP         A-record returned for the zone  (default 10.0.0.53)
    ANSWER_TXT        TXT-record returned for the zone(default dns-tunnel-test)
    UPSTREAM_DNS      real resolver to forward to      (default 1.1.1.1)
    UPSTREAM_PORT     upstream port                    (default 53)
    UPSTREAM_TIMEOUT  forward timeout, seconds         (default 5)
    LISTEN_ADDR       bind address                     (default 0.0.0.0)
    LISTEN_PORT       bind port                        (default 53)
    CAPTURE_DIR       where session files are written  (default ./captures)
    CAPTURE_START     start-marker label               (default start)
    CAPTURE_END       end-marker label                 (default end)
    CAPTURE_DECODE    reassemble base32 payload 1/0    (default 1)
    CAPTURE_DEBOUNCE  ignore repeat markers within N s (default 2)
    UDP_BUFFER        SO_RCVBUF for the UDP socket, bytes (default 4194304)
                      The OS kernel maintains a FIFO receive queue of this size.
                      New arrivals are tail-dropped when it is full; existing
                      packets are never evicted. This is NOT a limit on total
                      transfer size -- only on bytes in transit at one instant.
                      For single-client sequential sends (one query, wait for
                      response, next query) the queue never holds more than one
                      packet, so this value has no effect on correctness.
                      Raise it (and net.core.rmem_max on Linux) only when
                      running multiple concurrent clients or parallel senders.

Requires: dnslib  (pip install dnslib)
"""

import argparse
import base64
import logging
import os
import socket
import sys
import threading
import time
from datetime import datetime

from dnslib import RR, QTYPE, RCODE, A, TXT
from dnslib.server import DNSServer, BaseResolver
from dnslib.proxy import ProxyResolver

log = logging.getLogger("dns-tunnel")


class CaptureManager:
    """Bracketed capture of queries between a start- and end-marker query.

    A query whose left-most label equals `start_label` (inside the zone) opens
    a new timestamped capture file; one whose left-most label equals `end_label`
    closes it. While a session is open, every query passed to record() is
    appended. Data labels of the form  <seqhex>.<base32chunk>.<domain>  are also
    collected and, on close, reassembled + base32-decoded back to raw bytes.

    All state is guarded by a lock; record() is called from both the UDP and TCP
    handler threads. Only fast file writes happen under the lock -- never any
    network I/O.
    """

    def __init__(self, outdir, start_label, end_label, decode=True,
                 debounce=2.0):
        self.outdir = outdir
        self.start_label = start_label.lower()
        self.end_label = end_label.lower()
        self.decode = decode
        self.debounce = debounce      # ignore repeat markers within N seconds
        self.lock = threading.Lock()
        self.active = False
        self.disabled = False         # set if the capture dir is unwritable
        self.fh = None
        self.path = None
        self.chunks = {}              # seq -> base32 label
        self.count = 0
        self.last_start = 0.0         # monotonic time of last accepted start
        self.last_end = 0.0           # monotonic time of last accepted end

    # -- internal helpers (call with lock held) --------------------------
    def _open(self, client):
        """Open a new session file. On failure, disable capture (no crash)."""
        try:
            os.makedirs(self.outdir, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            self.path = os.path.join(self.outdir, "capture-%s.log" % ts)
            # avoid clobbering if two sessions start in the same second
            n = 1
            while os.path.exists(self.path):
                self.path = os.path.join(
                    self.outdir, "capture-%s-%d.log" % (ts, n))
                n += 1
            self.fh = open(self.path, "a", buffering=1)  # line-buffered
        except OSError as exc:
            self.disabled = True
            self.active = False
            self.fh = None
            log.warning("capture disabled: cannot write to %s (%s). "
                        "DNS resolution continues normally.", self.outdir, exc)
            return
        self.active = True
        self.chunks = {}
        self.count = 0
        self._write("# capture started %s by %s"
                    % (datetime.now().isoformat(timespec="seconds"), client))

    def _write(self, line):
        if self.fh:
            self.fh.write(line + "\n")

    def _reassemble(self):
        if not (self.decode and self.chunks):
            return
        keys = sorted(self.chunks)
        expected = list(range(keys[-1] + 1))
        missing = [k for k in expected if k not in self.chunks]
        if missing:
            self._write("# reassembly aborted: %d/%d chunk(s) missing (first: %d, last: %d)"
                        % (len(missing), len(expected), missing[0], missing[-1]))
            self._write("# tip: use --tcp or --delay to avoid UDP packet loss on large payloads")
            return
        ordered = "".join(self.chunks[k] for k in keys)
        pad = "=" * ((8 - len(ordered) % 8) % 8)
        try:
            data = base64.b32decode(ordered.upper() + pad)
        except Exception as exc:
            self._write("# reassembly failed: %s" % exc)
            return
        bin_path = os.path.splitext(self.path)[0] + ".bin"
        try:
            with open(bin_path, "wb") as fh:
                fh.write(data)
        except OSError as exc:
            self._write("# could not write %s: %s" % (bin_path, exc))
            bin_path = "(not written)"
        try:
            text = data.decode("utf-8")
            self._write("# reassembled %d byte(s) from %d chunk(s) -> %s"
                        % (len(data), len(self.chunks), bin_path))
            self._write("# decoded text: %s" % text)
        except UnicodeDecodeError:
            self._write("# reassembled %d byte(s) (binary) from %d chunk(s) -> %s"
                        % (len(data), len(self.chunks), bin_path))

    def _close(self, client):
        self._write("# capture ended %s by %s (%d queries logged)"
                    % (datetime.now().isoformat(timespec="seconds"),
                       client, self.count))
        self._reassemble()
        try:
            self.fh.close()
        finally:
            self.fh = None
            self.active = False

    # -- public API ------------------------------------------------------
    def record(self, qname, qtype, client, scope, markers=True):
        """Log one query if a session is active; handle start/end markers.

        `markers` should be True only for in-zone queries -- a forwarded query
        such as start.example.com must never toggle a capture session.

        Repeat start/end markers arriving within `debounce` seconds are treated
        as transport retransmissions and ignored, so a duplicated start can't
        split a capture into an orphan file plus the real one.

        Returns a short tag describing what happened ('start', 'end', 'logged',
        'dup-ignored', or '' when idle) -- only used to annotate the console log.
        """
        if self.disabled:
            return ""
        first = qname.split(".", 1)[0].lower()
        now = time.monotonic()
        with self.lock:
            if self.disabled:                      # re-check under lock
                return ""

            if markers and first == self.start_label:
                if now - self.last_start < self.debounce:
                    return "start (dup ignored)"   # retransmitted marker
                self.last_start = now
                if self.active:
                    self._close(client)            # genuine restart
                self._open(client)
                if self.disabled:
                    return "capture disabled (dir unwritable)"
                return "start -> %s" % os.path.basename(self.path)

            if markers and first == self.end_label:
                if now - self.last_end < self.debounce:
                    return "end (dup ignored)"      # retransmitted marker
                self.last_end = now
                if not self.active:
                    return "end (no active session)"
                path = self.path
                self._close(client)
                return "end -> %s" % os.path.basename(path)

            if not self.active:
                return ""
            # normal query inside an open session
            self.count += 1
            self._write("%s\t%s\t%-5s\t%s"
                        % (datetime.now().isoformat(timespec="seconds"),
                           scope, qtype, qname))
            # collect <seqhex>.<chunk>.<domain> for reassembly (in-zone only)
            if self.decode and markers:
                labels = qname.split(".")
                if len(labels) >= 2:
                    try:
                        seq = int(labels[0], 16)
                        self.chunks[seq] = labels[1]
                    except ValueError:
                        pass
            return "logged"


class SplitResolver(BaseResolver):
    """Answer locally for one zone, proxy everything else upstream."""

    def __init__(self, domain, answer_ip, txt_answer,
                 upstream, upstream_port, timeout, capture=None):
        self.domain = domain.rstrip(".").lower()
        self.answer_ip = answer_ip or None
        self.txt_answer = txt_answer or None
        self.upstream = "{}:{}".format(upstream, upstream_port)
        self.proxy = ProxyResolver(upstream, upstream_port, timeout)
        self.capture = capture

    def _is_local(self, qname):
        return qname == self.domain or qname.endswith("." + self.domain)

    def resolve(self, request, handler):
        qname_obj = request.q.qname
        qname = str(qname_obj).rstrip(".").lower()
        qtype = QTYPE.get(request.q.qtype, str(request.q.qtype))
        client = handler.client_address[0]
        proto = getattr(handler, "protocol", "udp")

        # ---- local zone (authoritative) --------------------------------
        if self._is_local(qname):
            tag = ""
            if self.capture:
                tag = self.capture.record(qname, qtype, client, "LOCAL",
                                          markers=True)
            log.info("LOCAL  %-5s %-60s from %s/%s%s", qtype, qname, client,
                     proto, ("  [%s]" % tag) if tag else "")
            reply = request.reply()

            if request.q.qtype == QTYPE.A and self.answer_ip:
                reply.add_answer(
                    RR(qname_obj, QTYPE.A, rdata=A(self.answer_ip), ttl=60))
            elif request.q.qtype == QTYPE.TXT and self.txt_answer:
                reply.add_answer(
                    RR(qname_obj, QTYPE.TXT, rdata=TXT(self.txt_answer), ttl=60))
            # any other type -> NOERROR with empty answer section.
            # This is intentional: a tunnelling client mostly cares that the
            # query reached the authoritative server and was logged.
            return reply

        # ---- everything else (forward) ---------------------------------
        if self.capture:
            # log forwarded queries too while a session is open, but they can
            # never act as start/end markers.
            self.capture.record(qname, qtype, client, "FWD", markers=False)
        log.info("FWD    %-5s %-60s from %s -> %s", qtype, qname, client,
                 self.upstream)
        try:
            return self.proxy.resolve(request, handler)
        except Exception as exc:  # upstream unreachable / timeout
            log.warning("upstream error for %s: %s", qname, exc)
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply


def _env(name, default=None):
    return os.environ.get(name, default)


def build_args():
    p = argparse.ArgumentParser(
        description="Split-horizon DNS server for DNS-tunnelling lab tests.")
    p.add_argument("--domain", default=_env("TUNNEL_DOMAIN", "tunnel.example"),
                   help="domain answered locally (with all subdomains)")
    p.add_argument("--answer-ip", default=_env("ANSWER_IP", "10.0.0.53"),
                   help="A record returned for the local zone ('' to disable)")
    p.add_argument("--txt", default=_env("ANSWER_TXT", "dns-tunnel-test"),
                   help="TXT record returned for the local zone ('' to disable)")
    p.add_argument("--upstream", default=_env("UPSTREAM_DNS", "1.1.1.1"),
                   help="real resolver to forward non-local queries to")
    p.add_argument("--upstream-port", type=int,
                   default=int(_env("UPSTREAM_PORT", "53")))
    p.add_argument("--listen", default=_env("LISTEN_ADDR", "0.0.0.0"))
    p.add_argument("--port", type=int, default=int(_env("LISTEN_PORT", "53")))
    p.add_argument("--timeout", type=float,
                   default=float(_env("UPSTREAM_TIMEOUT", "5")))
    p.add_argument("--capture-dir", default=_env("CAPTURE_DIR", "./captures"),
                   help="directory for bracketed capture files")
    p.add_argument("--capture-start", default=_env("CAPTURE_START", "start"),
                   help="left-most label that opens a capture session")
    p.add_argument("--capture-end", default=_env("CAPTURE_END", "end"),
                   help="left-most label that closes a capture session")
    p.add_argument("--no-decode", action="store_true",
                   default=_env("CAPTURE_DECODE", "1") == "0",
                   help="do not reassemble/base32-decode captured chunks")
    p.add_argument("--capture-debounce", type=float,
                   default=float(_env("CAPTURE_DEBOUNCE", "2")),
                   help="ignore repeat start/end markers within N seconds "
                        "(absorbs UDP retransmits; default 2)")
    p.add_argument("--udp-buffer", type=int,
                   default=int(_env("UDP_BUFFER", str(4 * 1024 * 1024))),
                   help="UDP socket receive buffer size in bytes "
                        "(default 4 MiB); raise this or net.core.rmem_max "
                        "if chunks are dropped under high-rate captures")
    return p.parse_args()


def main():
    args = build_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    capture = CaptureManager(
        outdir=args.capture_dir,
        start_label=args.capture_start,
        end_label=args.capture_end,
        decode=not args.no_decode,
        debounce=args.capture_debounce,
    )

    resolver = SplitResolver(
        domain=args.domain,
        answer_ip=args.answer_ip,
        txt_answer=args.txt,
        upstream=args.upstream,
        upstream_port=args.upstream_port,
        timeout=args.timeout,
        capture=capture,
    )

    log.info("Authoritative for *.%s -> A=%s TXT=%r",
             args.domain.rstrip("."), args.answer_ip or "(none)", args.txt or "")
    log.info("Forwarding all other queries to %s:%s",
             args.upstream, args.upstream_port)
    log.info("Capture: %s.%s starts, %s.%s ends -> %s (decode=%s)",
             args.capture_start, args.domain.rstrip("."),
             args.capture_end, args.domain.rstrip("."),
             args.capture_dir, not args.no_decode)
    log.info("Listening on %s:%s (UDP + TCP)", args.listen, args.port)

    udp = DNSServer(resolver, port=args.port, address=args.listen, tcp=False)
    tcp = DNSServer(resolver, port=args.port, address=args.listen, tcp=True)

    before = udp.server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    try:
        udp.server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.udp_buffer)
    except OSError as exc:
        log.warning("could not set UDP recv buffer to %d bytes: %s "
                    "(try raising net.core.rmem_max or running as root)",
                    args.udp_buffer, exc)
    after = udp.server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    log.info("UDP recv buffer: %d bytes (was %d, requested %d%s)",
             after, before, args.udp_buffer,
             "" if after >= args.udp_buffer else " -- kernel capped it")

    udp_started = False
    try:
        udp.start_thread()
        udp_started = True
        tcp.start_thread()
    except PermissionError:
        log.error("Permission denied binding port %s. Port 53 needs root or "
                  "CAP_NET_BIND_SERVICE.", args.port)
        if udp_started:
            udp.stop()
        sys.exit(1)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("shutting down")
        udp.stop()
        tcp.stop()


if __name__ == "__main__":
    main()
