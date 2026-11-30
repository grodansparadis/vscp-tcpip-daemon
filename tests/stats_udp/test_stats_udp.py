#!/usr/bin/env python3
"""Connection statistics over UDP (-u host:port)

    python3 tests/stats_udp/test_stats_udp.py --vscpd build/bin/vscpd

Starts vscpd with a temporary configuration, connects with the text
protocol, fails two logins, logs in and quits, and checks the "connect" and
"disconnect" datagrams. Also checks that nothing is sent without -u and that
an invalid -u stops the daemon. Needs PyNaCl (for the password hashes).
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

VSCPD = None


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Daemon:
    """vscpd with a temporary configuration"""

    def __init__(self, extra_args):
        import nacl.pwhash

        self.folder = tempfile.mkdtemp(prefix="vscpd-stats-test-")
        self.port = free_port()
        self.password = uuid.uuid4().hex
        key_path = os.path.join(self.folder, "vscp.key")
        with open(key_path, "w") as handle:
            handle.write(os.urandom(32).hex().upper() + "\n")
        os.chmod(key_path, 0o600)
        config = {
            "guid": "FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:00:00:01",
            "logging": {"file-enable-log": False, "syslog-enable-log": False, "udp-enable-log": False,
                        "console-enable-log": True, "console-log-level": "info"},
            "security": {"key": key_path},
            "tcpip": {"interface-address": "tcp://127.0.0.1:{}".format(self.port)},
            "remoteuser": [{"username": "admin",
                            "password": nacl.pwhash.str(self.password.encode()).decode(),
                            "privilege": "admin", "allowed_remotes": "", "allowed_events": "*:*"}],
        }
        config_path = os.path.join(self.folder, "vscpd.json")
        with open(config_path, "w") as handle:
            json.dump(config, handle)
        self.log = open(os.path.join(self.folder, "vscpd.log"), "w")
        self.process = subprocess.Popen([VSCPD, "-s", "-r", self.folder, "-c", config_path] + extra_args,
                                        stdout=self.log, stderr=subprocess.STDOUT, cwd=self.folder)

    def wait_ready(self):
        deadline = time.monotonic() + 15
        while True:
            if self.process.poll() is not None:
                raise RuntimeError("vscpd exited early, see " + self.log.name)
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError("vscpd did not start, see " + self.log.name)
                time.sleep(0.1)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.close()
        shutil.rmtree(self.folder, ignore_errors=True)


class TextClient:
    """Minimal text protocol client"""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buffer = b""
        self.read_until_ok()  # Welcome

    def read_until_ok(self):
        while b"+OK" not in self.buffer and b"-OK" not in self.buffer:
            data = self.sock.recv(4096)
            if not data:
                break
            self.buffer += data
        reply, self.buffer = self.buffer, b""
        return reply.decode(errors="replace")

    def command(self, text):
        self.sock.sendall(text.encode() + b"\r\n")
        return self.read_until_ok()

    def close(self):
        self.sock.close()


class StatsUdpTest(unittest.TestCase):

    def setUp(self):
        self.collector = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.collector.bind(("127.0.0.1", 0))
        self.collector.settimeout(5)
        self.daemons = []

    def tearDown(self):
        for daemon in self.daemons:
            daemon.stop()
        self.collector.close()

    def start(self, extra_args):
        daemon = Daemon(extra_args)
        self.daemons.append(daemon)
        return daemon

    def receive(self, event):
        """Next datagram with this event"""
        while True:
            data, _ = self.collector.recvfrom(65535)
            msg = json.loads(data.decode())
            if msg.get("event") == event:
                return msg

    def test_connect_and_disconnect(self):
        daemon = self.start(["-u", "127.0.0.1:{}".format(self.collector.getsockname()[1])])
        daemon.wait_ready()
        # wait_ready made a connection too: skip its datagrams
        self.receive("connect")
        self.receive("disconnect")

        client = TextClient(daemon.port)
        connect = self.receive("connect")
        self.assertEqual(1, connect["vscp-stats"])
        self.assertEqual("vscp-tcpip-daemon", connect["daemon"])
        self.assertEqual("127.0.0.1", connect["remote-address"])
        self.assertEqual(daemon.port, connect["local-port"])
        self.assertFalse(connect["tls"])
        self.assertEqual(1, connect["connections"])
        self.assertTrue(connect["time"].endswith("Z"))

        # Unknown user, then a wrong password: the server closes the connection
        self.assertIn("-OK", client.command("USER nobody"))
        self.assertIn("+OK", client.command("USER admin"))
        self.assertIn("-OK", client.command("PASS wrong"))
        client.close()

        failed = self.receive("disconnect")
        self.assertEqual(connect["client-id"], failed["client-id"])
        self.assertEqual(connect["seq"] + 1, failed["seq"])
        self.assertFalse(failed["authenticated"])
        self.assertEqual("", failed["user"])
        self.assertEqual(2, failed["login-failures"])
        reasons = [(f["user"], f["reason"]) for f in failed["failed-logins"]]
        self.assertEqual([("nobody", "unknown-user"), ("admin", "wrong-password")], reasons)
        self.assertEqual(0, failed["connections"])
        self.assertTrue(failed["connected-at"].endswith("Z"))

        # A good login
        client = TextClient(daemon.port)
        connect = self.receive("connect")
        self.assertIn("+OK", client.command("USER admin"))
        self.assertIn("+OK", client.command("PASS " + daemon.password))
        self.assertIn("+OK", client.command("NOOP"))
        time.sleep(0.2)
        client.command("QUIT")
        client.close()

        disconnect = self.receive("disconnect")
        self.assertEqual(connect["client-id"], disconnect["client-id"])
        self.assertEqual("admin", disconnect["user"])
        self.assertTrue(disconnect["authenticated"])
        self.assertEqual(0, disconnect["login-failures"])
        self.assertEqual([], disconnect["failed-logins"])
        self.assertGreaterEqual(disconnect["duration-ms"], 200)
        self.assertGreater(disconnect["bytes-in"], 30)
        self.assertGreater(disconnect["bytes-out"], 100)
        self.assertFalse(disconnect["binary-mode"])
        self.assertEqual(0, disconnect["connections"])

    def test_disabled_by_default(self):
        daemon = self.start([])
        daemon.wait_ready()
        client = TextClient(daemon.port)
        client.command("QUIT")
        client.close()
        self.collector.settimeout(1.5)
        with self.assertRaises(socket.timeout):
            self.collector.recvfrom(65535)

    def test_invalid_collector_stops_the_daemon(self):
        daemon = self.start(["-u", "no-port-given"])
        self.assertNotEqual(0, daemon.process.wait(timeout=15))


def main():
    global VSCPD
    parser = argparse.ArgumentParser()
    parser.add_argument("--vscpd", required=True, help="path to the vscpd executable")
    args, rest = parser.parse_known_args()
    VSCPD = os.path.abspath(args.vscpd)
    unittest.main(argv=[sys.argv[0]] + rest)


if __name__ == "__main__":
    main()
