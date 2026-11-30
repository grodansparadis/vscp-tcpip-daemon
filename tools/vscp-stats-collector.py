#!/usr/bin/env python3
"""Collector for the connection statistics of the VSCP daemons.

vscp-tcpip-daemon and vscp-mqtt-daemon send a JSON datagram over UDP when a
connection is made or closed, if they are started with -u host:port. This
script receives them and prints one line per datagram. With --jsonl the
datagrams are also appended, one per line, to a file.

    python3 tools/vscp-stats-collector.py --listen 0.0.0.0:9700
    vscpd -u collector-host:9700 ...

Only the Python standard library is used.
"""

import argparse
import json
import socket
import sys


def parse_address(text):
    """host:port or [ipv6]:port"""
    if text.startswith("["):
        host, _, port = text[1:].partition("]:")
    else:
        host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise argparse.ArgumentTypeError("expected host:port or [address]:port")
    return host, int(port)


def describe(msg):
    """One line for a datagram."""
    who = "{}@{}".format(msg.get("daemon", "?"), msg.get("host", "?"))
    event = msg.get("event", "?")
    if "remote-address" in msg:
        # vscp-tcpip-daemon client connection
        peer = "client {} {}:{}".format(msg.get("client-id"), msg.get("remote-address"), msg.get("remote-port"))
        if msg.get("tls"):
            peer += " tls"
    else:
        # vscp-mqtt-daemon broker link
        peer = "{} '{}' broker {}:{}".format(msg.get("link", "?"), msg.get("name", ""), msg.get("broker"),
                                             msg.get("port"))
        if msg.get("tls"):
            peer += " tls"
        if "result" in msg and msg.get("result") != 0:
            peer += " REFUSED: {}".format(msg.get("result-text", msg.get("result")))
    text = "{} {:<10} {} {}".format(msg.get("time", ""), event, who, peer)
    if event == "disconnect":
        text += " after {:.1f} s".format(msg.get("duration-ms", 0) / 1000.0)
        if "bytes-in" in msg:
            text += " in {}B/{}ev out {}B/{}ev".format(msg.get("bytes-in"), msg.get("events-in"),
                                                      msg.get("bytes-out"), msg.get("events-out"))
        else:
            text += " in {}ev out {}ev".format(msg.get("events-in"), msg.get("events-out"))
        if msg.get("user"):
            text += " user={}{}".format(msg["user"], "" if msg.get("authenticated") else " (not authenticated)")
        if msg.get("login-failures"):
            failed = ", ".join("{}:{}".format(f.get("user"), f.get("reason")) for f in msg.get("failed-logins", []))
            text += " LOGIN FAILURES {} [{}]".format(msg["login-failures"], failed)
    if "connections" in msg:
        text += " (open: {})".format(msg["connections"])
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--listen", type=parse_address, default=("0.0.0.0", 9700),
                        help="address to listen on (default 0.0.0.0:9700)")
    parser.add_argument("--jsonl", help="also append every datagram to this file (JSON lines)")
    parser.add_argument("--raw", action="store_true", help="print the JSON instead of a summary")
    args = parser.parse_args()

    host, port = args.listen
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print("Listening for VSCP statistics on {}:{}".format(host, port), file=sys.stderr)

    out = open(args.jsonl, "a", encoding="utf-8") if args.jsonl else None
    try:
        while True:
            data, sender = sock.recvfrom(65535)
            try:
                msg = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                print("Not a statistics datagram from {}".format(sender[0]), file=sys.stderr)
                continue
            if not isinstance(msg, dict) or msg.get("vscp-stats") != 1:
                print("Unknown datagram from {}".format(sender[0]), file=sys.stderr)
                continue
            msg.setdefault("sender", sender[0])
            print(json.dumps(msg) if args.raw else describe(msg), flush=True)
            if out:
                out.write(json.dumps(msg) + "\n")
                out.flush()
    except KeyboardInterrupt:
        pass
    finally:
        if out:
            out.close()


if __name__ == "__main__":
    main()
