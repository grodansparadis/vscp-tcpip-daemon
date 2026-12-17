# Introduction to the VSCP TCP/IP Daemon

The VSCP TCP/IP daemon (`vscpd`) is the server of [VSCP & Friends](https://www.vscp.org). It collects VSCP events from buses, devices and services through **drivers**, and lets **clients** send and receive those events over the **[VSCP Link Protocol](#the-vscp-link-protocol)** (TCP/IP, port 9598, optionally with TLS).

![The daemon with its clients and drivers](./images/vscpd_overview.svg)

* **Clients** connect to the daemon's built-in Link Protocol server: [VSCP Works](https://github.com/grodansparadis/vscp-works-qt), [vscp-cli](https://github.com/grodansparadis/vscp-cli), [Node-RED](https://github.com/grodansparadis/node-red-contrib-vscp-tcp), your own programs (libraries for [C/C++](https://github.com/grodansparadis/vscp-helper-lib), [Python](https://github.com/grodansparadis/pyvscp) and [JavaScript/node.js](https://github.com/grodansparadis/node-vscp-tcp)), or simply `telnet`. Each client logs in as a user, with its own rights and the events it may send and receive.
* **Drivers** are shared libraries the daemon loads. A driver connects a CAN bus, an RS-485 segment, a smart meter, Shelly or Tasmota devices, the GPIO pins of a Raspberry Pi, a database, a decision matrix, another VSCP server and much more. See [Drivers you can use](./available_drivers.md).
* **The daemon routes events.** An event from a driver goes to every client and every other driver whose filter lets it through, and an event a client sends goes to the drivers and the other clients. A button on a CAN node can switch a Shelly relay, be stored in a database and be shown in VSCP Works at the same time.

Devices do not need to understand VSCP themselves. A driver translates a device's own protocol into VSCP events, so the rest of the system sees one event model whatever the hardware is. Replace a Zigbee lamp with a CAN lamp, and the applications that switch it do not change.

The daemon also

* sends a Level II heartbeat and a [high end server capabilities](https://grodansparadis.github.io/vscp-doc-spec/#/./class2.protocol?id=type20) event, so clients can find it (see [Server discovery](./server_discovery.md)),
* logs to the console, a file, syslog or UDP (see [Logging](./logging.md)), and can report every client connection to a collector (see [Connection statistics over UDP](./statistics_udp.md)),
* runs as a systemd service under its own user `vscp` on Linux and the Raspberry Pi. There are packages for Windows and macOS too.

VSCP versions use the format `year.month.patch` rather than `major.minor.patch`. The year and month are written as two digits, and the final number identifies the patch release.

## Getting started

1. Install the package for your system from the [releases page](https://github.com/grodansparadis/vscp-tcpip-daemon/releases) (see [Setting up the system](./setting_up_the_system.md)). The daemon starts and listens on `tcp://127.0.0.1:9598`.
2. Connect with `telnet localhost 9598` and log in with the user `vscp` and the password `secret` (change it, see [Security and TLS](./security_tls.md)).
3. Install and add the [drivers](./available_drivers.md) you need in `/etc/vscp/vscpd.json` (see [Driver interfaces](./driver_interfaces.md) for complete examples) and restart the daemon.
4. Connect [VSCP Works](https://github.com/grodansparadis/vscp-works-qt) to the daemon to see the events, and to configure your nodes over their registers.

No hardware yet? The [VSCP Simulator](https://github.com/grodansparadis/vscp-simulator) connects to the daemon as a simulated VSCP node, for example a Blinky node with a LED, a button and a decision matrix.

## The VSCP Link Protocol

The VSCP Link Protocol (also called the VSCP TCP/IP Link Protocol) is a lightweight, text-based protocol for communication between a client and a VSCP node or server over TCP/IP. It is used by full servers as well as small embedded Ethernet or Wi-Fi nodes that expose VSCP functions over a network.

A VSCP event carries structured information rather than a device-specific message. Its fields include the event's priority, class, type, source GUID, timestamp, and data. Because all VSCP devices use this shared event model, they can exchange information without needing to understand one another's hardware protocols.

### How it works

The protocol uses a simple command-and-response format, similar to POP3. You can test it with a script, a program, or a plain-text client such as `telnet`:

- The client sends a command as a single line of text terminated by CR/LF.
- The server responds with `+OK` on success or `-OK` on failure. It may add a short description after ` - `.
- Commands that return data send one or more data lines, followed by a final `+OK` or `-OK` status line.

The default TCP port is **9598**. A device may also offer the interface on other ports or network interfaces.

A short session might look like this:

```
telnet localhost 9598
+OK - Success.
user admin
+OK - User name accepted, password please.
pass secret
+OK - Success.
send 0,20,3,,,,-,0,1,35
+OK - Success.
retr 1
0,20,3,0,,1729448400000000000,FF:FF:FF:FF:FF:FF:FF:FE:00:05:93:8C:02:20:00:01,0,1,35
+OK - Success.
quit
+OK - Success.
```

An event is written as comma-separated fields in this order: `head,class,type,obid,datetime,timestamp,GUID,data0,data1,...`. If the GUID is `-` or empty, the interface uses its own GUID. For new implementations, leave `datetime` empty and provide `timestamp` as a 64-bit Unix timestamp in nanoseconds. The older `datetime` and microsecond timestamp format remains supported for compatibility.

### Common commands

| Command | Description |
| :------ | :---------- |
| `USER` / `PASS` | Log in with a username and password. |
| `CHALLENGE` | Get a session ID, used for challenge-based login. |
| `NOOP` | Do nothing; useful for checking that the connection is alive. |
| `SEND` | Send an event. |
| `RETR [n]` | Retrieve one or more events from the client's input queue. |
| `RCVLOOP` / `QUITLOOP` | Start or stop a mode in which the server pushes events to the client as soon as they arrive, so the client does not need to poll. |
| `CDTA` / `CHKDATA` | Get the number of events waiting in the input queue. |
| `CLRA` / `CLRALL` | Clear all events in the input queue. |
| `SFLT` / `SMSK` | Set the filter and mask that select which events the client receives. |
| `GGID` / `SGID` | Get or set the GUID of the channel. |
| `CHID`, `STAT`, `INFO` | Get the channel ID, statistics or status information. |
| `VERS`, `WCYD` | Get the interface version, or ask what the server can do. |
| `HELP`, `QUIT` | Show help, or close the connection. |

Implementations can add their own commands; by convention, custom command names start with `X` (for example, `XMYCOMMAND`).

### Security and access control

Each user account can be restricted in several ways:

- **Allowed hosts** – the addresses or networks the user may connect from (wildcards such as `192.168.1.*` are allowed).
- **Privilege level** – a value from 0 (lowest) to 15 (highest) that determines which commands the user may run.
- **Allowed events** – the events the user may send.
- **Receive filter and mask** – the events the user will receive.

Connections can be protected with TLS when the server is configured for it. For small embedded devices where TLS is impractical, the specification also describes a lighter AES-128/192/256 encryption scheme.

### Using the Link Protocol with the daemon

The Link Protocol server is built into the daemon. It is configured in the [tcpip section](./configuring_the_vscp_daemon.md#config-tcpip) of the configuration file: one or more listening addresses, `tcp://` or `tls://`. A new installation listens on `tcp://127.0.0.1:9598`, the local machine only. The users and their rights are in the [remoteuser section](./security_tls.md).

* To try it, connect with `telnet localhost 9598` and log in. All commands are in the [command reference](./tcpip_link_commands.md).
* For fast clients there is also a [binary mode](./binary_tcp_mode.md) on the same connection.
* To connect the daemon to another server or node that provides the Link Protocol (another daemon, or a VSCP node with Ethernet or Wi-Fi), use the [vscpl2drv-tcpiplink driver](https://github.com/grodansparadis/vscpl2drv-tcpiplink). Events then flow both ways between the two systems.

For the full protocol, see the [VSCP TCP/IP link protocol specification](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_tcpiplink).

## VSCP and MQTT

This daemon does not use MQTT. If you want VSCP events on an MQTT broker, use the [VSCP MQTT daemon](https://github.com/grodansparadis/vscp-mqtt-daemon). It loads the same drivers, and with the [vscpl2drv-tcpiplink driver](https://github.com/grodansparadis/vscpl2drv-tcpiplink) it can link to this daemon, so events from the drivers here reach MQTT and the other way round. See [VSCP over MQTT](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_over_mqtt) in the specification.

## Changes since version 14

Version 15 was a rewrite in standard C++. Several features that were built into version 14 are drivers now, so the daemon stays small and you load only what you use:

| Version 14 feature | Now |
| ------------------ | --- |
| Web server, websockets (ws1, ws2), REST | [vscpl2drv-websocksrv](https://github.com/grodansparadis/vscpl2drv-websocksrv) (websockets and static pages) and [vscpl2drv-websrv](https://github.com/grodansparadis/vscpl2drv-websrv) (web server, websockets and REST) |
| Decision matrix | [vscpl2drv-dm](https://github.com/grodansparadis/vscpl2drv-dm), faster and with more actions |
| Tables | [vscpl2drv-table](https://github.com/grodansparadis/vscpl2drv-table) |
| Remote variables | [vscpl2drv-variable](https://github.com/grodansparadis/vscpl2drv-variable) |
| UDP and multicast interfaces | [vscpl2drv-udp](https://github.com/grodansparadis/vscpl2drv-udp) and [vscpl2drv-multicast](https://github.com/grodansparadis/vscpl2drv-multicast) |
| Automation (sunrise, sunset, …) | [vscpl2drv-automation](https://github.com/grodansparadis/vscpl2drv-automation) |

The Link Protocol server, the users and their rights, TLS, the Level I and Level II driver interfaces and the server heartbeats are still in the daemon. The configuration file is JSON (`/etc/vscp/vscpd.json`), and the files are installed in [new folders](./files_and_directory_structure.md).

## Support

To report a bug, [open an issue](https://github.com/grodansparadis/vscp/issues). For general VSCP discussions, visit [GitHub Discussions](https://github.com/grodansparadis/vscp/discussions).

Find documentation for VSCP projects at [docs.vscp.org](https://docs.vscp.org/). For protocol details, see the [VSCP specification](https://grodansparadis.github.io/vscp-doc-spec/#/).

## Acknowledgements

Thank you to our [sponsors](https://github.com/sponsors/grodansparadis) and to everyone who supports the project at [vscp.org](https://vscp.org). Your support helps keep VSCP development moving forward.

The daemon also uses these open-source projects:

- [nlohmann JSON](https://github.com/nlohmann/json)
- [Expat](https://github.com/libexpat/libexpat)
- [spdlog](https://github.com/gabime/spdlog)
- [libsodium](https://github.com/jedisct1/libsodium)


We thank the teams and contributors who maintain these projects.

_Great things are built on the shoulders of giants._

[filename](./bottom_copyright.md ':include')
