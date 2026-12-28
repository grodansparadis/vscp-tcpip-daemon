#!/usr/bin/env python3
#
# RCVLOOP with a client that reads slower than events come: the server keeps
# at most its queue (20000 events) and a small send buffer for it, drops the
# rest and counts them as overruns (STAT), and the client stays connected.
# Before, every event went to the send buffer, which grew without limit.
#
#   python3 test_rcvloop.py --vscpd <path to vscpd>
#
# Needs PyNaCl (for the password hash).
#
# The MIT License (MIT) - Copyright © 2000-2026 Ake Hedman, the VSCP project

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

VSCPD = None
PASSWORD = uuid.uuid4().hex  # Only this run's daemons have it
TOTAL = 60000          # Events sent
QUEUE_LIMIT = 20000    # CLIENT_ITEM_MAX_SEND_QUEUE_SIZE


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Daemon:
    """A vscpd of its own. The tests run in parallel: another test's daemon can
    take the port that was free a moment ago, so the daemon is ready only when
    a login with this run's own password works (else: start again on another
    port)."""

    def __init__(self):
        last = None
        for _ in range(5):
            try:
                self.start()
                return
            except RuntimeError as e:
                last = e
                self.stop()
        raise last

    def start(self):
        import nacl.pwhash
        self.folder = tempfile.mkdtemp(prefix="vscpd-rcvloop-test-")
        self.port = free_port()
        key_path = os.path.join(self.folder, "vscp.key")
        with open(key_path, "w") as handle:
            handle.write(os.urandom(32).hex().upper() + "\n")
        os.chmod(key_path, 0o600)
        config = {
            "guid": "FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:00:00:03",
            "logging": {"file-enable-log": False, "syslog-enable-log": False, "udp-enable-log": False,
                        "console-enable-log": True, "console-log-level": "error"},
            "security": {"key": key_path},
            "tcpip": {"interface-address": "tcp://127.0.0.1:{}".format(self.port)},
            "remoteuser": [{"username": "admin",
                            "password": nacl.pwhash.str(PASSWORD.encode()).decode(),
                            "privilege": "admin", "allowed_remotes": "", "allowed_events": "*:*"}],
        }
        config_path = os.path.join(self.folder, "vscpd.json")
        with open(config_path, "w") as handle:
            json.dump(config, handle)
        self.log = open(os.path.join(self.folder, "vscpd.log"), "w")
        self.process = subprocess.Popen([VSCPD, "-s", "-r", self.folder, "-c", config_path],
                                        stdout=self.log, stderr=subprocess.STDOUT, cwd=self.folder)
        deadline = time.monotonic() + 30
        while True:
            if self.process.poll() is not None:
                raise RuntimeError("vscpd exited early, see " + self.log.name)
            try:
                login(self.port).close()  # Our own daemon, not another test's
                return
            except (OSError, ConnectionError, AssertionError):
                if time.monotonic() > deadline:
                    raise RuntimeError("vscpd did not answer a login on port {}".format(self.port))
                time.sleep(0.2)

    def stop(self):
        if getattr(self, "process", None) is None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process = None
        self.log.close()
        shutil.rmtree(self.folder, ignore_errors=True)


def read_until_ok(sock, buf=b""):
    while b"+OK" not in buf and b"-OK" not in buf:
        data = sock.recv(65536)
        if not data:
            raise ConnectionError("closed")
        buf += data
    return buf


def login(port, rcvbuf=0):
    s = socket.socket()
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.connect(("127.0.0.1", port))
    s.settimeout(20)
    read_until_ok(s)
    s.sendall(b"USER admin\r\n")
    read_until_ok(s)
    s.sendall(b"PASS " + PASSWORD.encode() + b"\r\n")
    assert b"+OK" in read_until_ok(s)
    return s


def is_event(line):
    """One of the test's events (class 20, type 3), not the daemon's own"""
    parts = line.split(b",")
    return len(parts) >= 8 and parts[1] == b"20" and parts[2] == b"3"


class SlowReceiveLoop(unittest.TestCase):
    def setUp(self):
        self.daemon = Daemon()

    def tearDown(self):
        self.daemon.stop()

    def test_slow_client_is_bounded(self):
        port = self.daemon.port
        slow = login(port, rcvbuf=4096)
        slow.sendall(b"RCVLOOP\r\n")
        read_until_ok(slow)  # and then: do not read

        pub = login(port)
        acks = [0]

        def count_replies():
            buf = b""
            while acks[0] < TOTAL:
                data = pub.recv(65536)
                if not data:
                    return
                buf += data
                lines = buf.split(b"\r\n")
                buf = lines.pop()
                acks[0] += sum(1 for line in lines if line.startswith((b"+OK", b"-OK")))

        reader = threading.Thread(target=count_replies)
        reader.start()
        command = b"SEND 0,20,3,0,,0,-,1,2,3,4,5,6,7,8\r\n"
        for _ in range(TOTAL // 1000):
            pub.sendall(command * 1000)
        reader.join(timeout=120)
        self.assertEqual(acks[0], TOTAL, "every SEND is answered")

        # The slow client reads now: what was kept for it, then nothing more
        # (in RCVLOOP the server also sends +OK each second)
        slow.settimeout(1)
        got, buf = 0, b""
        last_event = time.monotonic()
        while time.monotonic() - last_event < 3:
            try:
                data = slow.recv(65536)
            except socket.timeout:
                continue
            if not data:
                break
            buf += data
            lines = buf.split(b"\r\n")
            buf = lines.pop()
            n = sum(1 for line in lines if is_event(line))
            if n:
                got += n
                last_event = time.monotonic()
        self.assertLess(got, TOTAL, "not every event was kept for the slow client")
        self.assertGreaterEqual(got, QUEUE_LIMIT, "the client queue was used")

        # Still connected: leave the loop and ask for the statistics
        slow.sendall(b"QUITLOOP\r\n")
        time.sleep(0.5)
        slow.sendall(b"STAT\r\n")
        buf = b""
        stat = None
        while stat is None:
            buf += slow.recv(65536)
            for line in buf.split(b"\r\n"):
                parts = line.split(b",")
                if len(parts) == 7 and all(p.isdigit() for p in parts):
                    stat = [int(p) for p in parts]
        overruns = stat[2]
        self.assertGreater(overruns, 0)
        # The overruns can also hold some of the daemon's own events (heartbeats)
        self.assertGreaterEqual(got + overruns, TOTAL, "each event is sent or counted as an overrun")
        self.assertLessEqual(got + overruns, TOTAL + 20)
        slow.close()
        pub.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vscpd", required=True)
    args, rest = parser.parse_known_args()
    VSCPD = os.path.abspath(args.vscpd)
    unittest.main(argv=[sys.argv[0]] + rest)
