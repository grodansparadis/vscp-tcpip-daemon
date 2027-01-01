#!/usr/bin/env python3
#
# Logins do not make the other clients wait: the password (Argon2id, about
# 0.2 s) is checked on a login thread. Commands sent after PASS wait for the
# login, and a wrong password still closes the connection.
#
#   python3 test_login.py --vscpd <path to vscpd>
#
# Needs PyNaCl (for the password hash).
#
# The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project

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
        self.folder = tempfile.mkdtemp(prefix="vscpd-login-test-")
        self.port = free_port()
        key_path = os.path.join(self.folder, "vscp.key")
        with open(key_path, "w") as handle:
            handle.write(os.urandom(32).hex().upper() + "\n")
        os.chmod(key_path, 0o600)
        config = {
            "guid": "FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:00:00:04",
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



def connect_user(port):
    s = socket.create_connection(("127.0.0.1", port))
    s.settimeout(60)
    read_until_ok(s)
    s.sendall(b"USER admin\r\n")
    read_until_ok(s)
    return s


class Login(unittest.TestCase):
    def setUp(self):
        self.daemon = Daemon()

    def tearDown(self):
        self.daemon.stop()

    def test_login_does_not_block_others(self):
        port = self.daemon.port
        busy = login(port)
        logins = [connect_user(port) for _ in range(4)]
        done = []
        lock = threading.Lock()

        def wait_login(s):
            read_until_ok(s)
            with lock:
                done.append(time.monotonic())

        start = time.monotonic()
        for s in logins:
            s.sendall(b"PASS " + PASSWORD.encode() + b"\r\n")
        threads = [threading.Thread(target=wait_login, args=(s,)) for s in logins]
        for t in threads:
            t.start()
        busy.sendall(b"NOOP\r\n")
        self.assertIn(b"+OK", read_until_ok(busy))
        noop_at = time.monotonic()
        for t in threads:
            t.join(timeout=120)
        self.assertEqual(len(done), 4, "all logins answered")
        # Two login threads: four checks take at least two rounds, while the
        # NOOP is answered at once. When the server thread checked the
        # passwords, the NOOP came with the last login (times as ratios, so
        # that slow machines give the same result).
        noop_time = noop_at - start
        login_time = max(done) - start
        self.assertLess(noop_time, login_time / 2,
                        "NOOP took {:.3f} s, the logins {:.3f} s".format(noop_time, login_time))
        for s in logins + [busy]:
            s.close()

    def test_commands_after_pass_wait_for_the_login(self):
        s = connect_user(self.daemon.port)
        s.sendall(b"PASS " + PASSWORD.encode() + b"\r\nNOOP\r\nVERS\r\n")
        buf = b""
        while buf.count(b"+OK") < 3:
            data = s.recv(65536)
            self.assertTrue(data, "connection closed")
            buf += data
        self.assertTrue(buf.startswith(b"+OK"), buf[:80])
        self.assertNotIn(b"-OK", buf)
        s.close()

    def test_wrong_password_closes(self):
        s = connect_user(self.daemon.port)
        s.sendall(b"PASS wrong\r\nNOOP\r\n")
        buf = b""
        while True:
            data = s.recv(65536)
            if not data:
                break
            buf += data
        self.assertIn(b"-OK", buf)
        self.assertNotIn(b"+OK", buf)
        s.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vscpd", required=True)
    args, rest = parser.parse_known_args()
    VSCPD = os.path.abspath(args.vscpd)
    unittest.main(argv=[sys.argv[0]] + rest)
