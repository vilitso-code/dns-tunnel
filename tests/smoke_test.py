#!/usr/bin/env python3
"""End-to-end smoke test for dns-tunnel.

Boots the server on a non-privileged port, runs a bracketed tunnel capture with
the client, and verifies that the payload is reassembled byte-for-byte. Used by
CI and runnable locally:

    pip install -r requirements.txt
    python tests/smoke_test.py

Exits non-zero on any failure.
"""

import glob
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVER = ROOT / "server" / "dns_server.py"
CLIENT = ROOT / "client" / "dns_test_client.py"

HOST = "127.0.0.1"
PORT = 5354                      # non-privileged: no root needed in CI
DOMAIN = "tunnel.example"
PAYLOAD = "dns-tunnel smoke test payload \u2014 1234567890"


def wait_ready(timeout=15.0):
    """Send minimal queries until the server answers, or give up."""
    client_dir = str(ROOT / "client")
    sys.path.insert(0, client_dir)
    import dns_test_client as c  # noqa: E402  (path set up just above)
    sys.path.remove(client_dir)

    _, packet = c.build_query(DOMAIN, c.QTYPES["A"])
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                s.sendto(packet, (HOST, PORT))
                s.recvfrom(4096)
                return True
        except OSError:
            time.sleep(0.3)
    return False


def main():
    capdir = tempfile.mkdtemp(prefix="dns-tunnel-smoke-")
    env = dict(
        os.environ,
        TUNNEL_DOMAIN=DOMAIN,
        LISTEN_ADDR=HOST,
        LISTEN_PORT=str(PORT),
        UPSTREAM_DNS=HOST,        # forwarding is not exercised by this test
        CAPTURE_DIR=capdir,
        CAPTURE_DEBOUNCE="0",     # single-shot client, no need to de-dup
    )

    server = subprocess.Popen([sys.executable, str(SERVER)], env=env)
    try:
        if not wait_ready():
            raise SystemExit("server did not become ready on %s:%d" % (HOST, PORT))

        subprocess.check_call([
            sys.executable, str(CLIENT),
            "--server", HOST, "--port", str(PORT),
            "--tunnel", "--domain", DOMAIN,
            "--data", PAYLOAD, "--bracket", "--settle", "0.2",
        ])

        # poll for the .bin file rather than sleeping a fixed amount
        deadline = time.time() + 5
        bins = []
        while time.time() < deadline:
            bins = glob.glob(os.path.join(capdir, "*.bin"))
            if bins:
                break
            time.sleep(0.1)

        if not bins:
            raise SystemExit("no capture .bin produced in %s" % capdir)
        recovered = pathlib.Path(bins[0]).read_bytes()
        if recovered != PAYLOAD.encode("utf-8"):
            raise SystemExit("payload mismatch: %r != %r"
                             % (recovered, PAYLOAD.encode("utf-8")))

        print("SMOKE TEST PASSED: recovered %r" % recovered.decode("utf-8"))
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        shutil.rmtree(capdir, ignore_errors=True)


if __name__ == "__main__":
    main()
