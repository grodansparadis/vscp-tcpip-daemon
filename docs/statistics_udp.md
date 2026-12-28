# Connection statistics over UDP

The VSCP daemon can tell a collector about every client connection: when it was made, when it was closed, how long it lasted, how much traffic it carried and how the client logged in. This is useful to watch who uses a server, to find clients that connect and disconnect over and over, and to see failed login attempts (for example password guessing) as they happen.

The statistics are **off by default**. Nothing is sent and nothing is collected unless the daemon is started with the `-u` switch.

## How it works

```
  clients ──tcp/ip──▶  vscpd  ──UDP datagram (JSON)──▶  collector
                         │                               (tools/vscp-stats-collector.py,
                         │  one datagram when a           your own program, a log
                         │  client connects and one       server, ...)
                         │  when it disconnects
```

- The daemon sends a datagram only **when something happens**: a client connects (`connect`) or a connection is closed (`disconnect`), by the client, by the server (for example after a wrong password) or because the line was lost. There is no periodic traffic.
- While a connection is open the daemon counts its bytes and events in both directions and notes every failed login. All of it is sent in the `disconnect` datagram, so one datagram describes the whole connection.
- Each datagram is one JSON object in a single UDP packet. The daemon never waits for the collector: a datagram is sent without blocking and is simply lost if no collector listens. The daemon works the same whether a collector runs or not.
- The collector addresses are resolved when the daemon starts. A name that cannot be resolved, or a malformed `-u` value, stops the daemon with an error, so a typing error is noticed at once.
- `seq` counts the datagrams from 1 each time the daemon starts. A gap means datagrams were lost on the way (UDP does not resend); `seq` starting over means the daemon was restarted.

## Turn it on

Give the collector's address with `-u`. It can be given more than once to send to several collectors.

```bash
vscpd -u 192.168.1.10:9700
vscpd -u stats.example.com:9700 -u [fd00::10]:9700   # two collectors, the second over IPv6
```

| Form | Example |
| ---- | ------- |
| Host name and port | `stats.example.com:9700` |
| IPv4 address and port | `192.168.1.10:9700` |
| IPv6 address and port | `[fd00::10]:9700` |

When the daemon runs as a service, add the switch to its command line: run `sudo systemctl edit vscpd` and add

```ini
[Service]
ExecStart=
ExecStart=/usr/sbin/vscpd -s -c /etc/vscp/vscpd.json -r /var/lib/vscp/vscpd -u 192.168.1.10:9700
```

(the empty `ExecStart=` clears the one of the unit), then `sudo systemctl restart vscpd`.

## The collector

`tools/vscp-stats-collector.py` receives the datagrams and prints one line for each. It only needs Python 3.

```bash
python3 tools/vscp-stats-collector.py --listen 0.0.0.0:9700
```

```
2026-11-30T12:50:08.751Z connect    vscp-tcpip-daemon@fluorine client 1 127.0.0.1:56372 (open: 1)
2026-11-30T12:50:09.417Z disconnect vscp-tcpip-daemon@fluorine client 1 127.0.0.1:56372 after 0.7 s in 73B/0ev out 304B/0ev user=admin LOGIN FAILURES 1 [bob:unknown-user] (open: 0)
```

| Option | Meaning |
| ------ | ------- |
| `--listen host:port` | Address to listen on (default `0.0.0.0:9700`). |
| `--jsonl file` | Also append every datagram to this file, one JSON object per line, for later analysis. |
| `--raw` | Print the JSON instead of the summary line. |

Any program that can receive UDP and read JSON can be used instead, for example a log server or a small script that stores the datagrams in a database.

## The datagrams

Every datagram has these fields:

| Field | Value |
| ----- | ----- |
| `vscp-stats` | Format version, `1`. |
| `seq` | Sequence number, from 1 when the daemon starts. |
| `time` | When the datagram was sent, UTC, ISO 8601 with milliseconds. |
| `daemon` | `vscp-tcpip-daemon`. |
| `version` | Daemon version. |
| `host` | Host name of the server. |
| `event` | `connect` or `disconnect`. |

### connect

Sent when a client connects, before it logs in.

| Field | Value |
| ----- | ----- |
| `client-id` | The daemon's id of the connection. The `disconnect` datagram has the same id. |
| `remote-address`, `remote-port` | The client's address and port. |
| `local-port` | The server port the client connected to. |
| `tls` | True if the client connected to a TLS (`stcp://`) listener. |
| `connections` | Open client connections, this one included. |

```json
{
  "vscp-stats": 1, "seq": 3, "time": "2026-11-30T12:50:08.751Z",
  "daemon": "vscp-tcpip-daemon", "version": "26.11.120", "host": "fluorine",
  "event": "connect",
  "client-id": 1, "remote-address": "127.0.0.1", "remote-port": 56372,
  "local-port": 9598, "tls": false, "connections": 1
}
```

### disconnect

Sent when the connection is closed. It has the fields of `connect` and:

| Field | Value |
| ----- | ----- |
| `connected-at` | When the client connected (UTC). |
| `duration-ms` | How long the connection was open, in milliseconds. |
| `bytes-in`, `bytes-out` | Bytes received from and sent to the client (after TLS decryption). |
| `events-in`, `events-out` | VSCP events received from and delivered to the client. |
| `user` | The user the client logged in as, `""` if it never logged in. |
| `authenticated` | True if the client logged in. |
| `login-failures` | Number of failed login attempts on the connection. |
| `failed-logins` | The first five failed attempts: `user` (the name that was tried, at most 64 characters) and `reason`: `unknown-user` (no such user), `wrong-password`, `host-denied` (the user may not connect from this address) or `busy` (more than 64 logins waited for their password check at the same time). |
| `binary-mode` | True if the client switched to the binary protocol. |
| `binary-encryption` | Encryption of the binary protocol (0 = none). |
| `connections` | Open client connections after this one closed. |

```json
{
  "vscp-stats": 1, "seq": 4, "time": "2026-11-30T12:50:09.417Z",
  "daemon": "vscp-tcpip-daemon", "version": "26.11.120", "host": "fluorine",
  "event": "disconnect",
  "client-id": 1, "remote-address": "127.0.0.1", "remote-port": 56372,
  "local-port": 9598, "tls": false,
  "connected-at": "2026-11-30T12:50:08.750Z", "duration-ms": 667,
  "bytes-in": 73, "bytes-out": 304, "events-in": 0, "events-out": 0,
  "user": "admin", "authenticated": true,
  "login-failures": 1, "failed-logins": [ { "user": "bob", "reason": "unknown-user" } ],
  "binary-mode": false, "binary-encryption": 0,
  "connections": 0
}
```

The server closes a connection after a wrong password. Such a connection shows up as a `disconnect` with `authenticated` false, an empty `user` and the attempts in `failed-logins`.

## Security

The datagrams are plain JSON. They hold client addresses and user names, and a name in `failed-logins` is whatever was typed, which can be a mistyped password. Send them only to a collector on a trusted network, or over a VPN or tunnel. Passwords themselves are never sent.

The switch opens no port on the server: the daemon only sends.

[filename](./bottom_copyright.md ':include')
