![Very Simple Control Protocol](./images/logo_100.png "Very Simple Control Protocol") 

# The VSCP tcp/ip daemon

**Describe software version:** ${/var/document-version}      
**Doc update:** ${/var/creation-time}       

Author Åke Hedman and [the VSCP project](https://www.vscp.org), [info@vscp.org](info@vscp.org)  

# Abstract

The VSCP tcp/ip daemon (`vscpd`) is an open source server that is part of [VSCP & Friends](https://www.vscp.org) and is built and maintained by [the VSCP project][vscpLink]. It collects VSCP events from buses, devices and services through drivers, routes them, and lets clients send and receive them over the [VSCP Link Protocol](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_tcpiplink), a simple text protocol over TCP/IP (port 9598) with users, rights and TLS.

Drivers connect the daemon to CAN buses, RS-485, smart meters, Shelly and Tasmota devices, Raspberry Pi hardware, databases, a decision matrix, other VSCP servers and more: see [Drivers you can use](./available_drivers.md). Clients such as [VSCP Works](https://github.com/grodansparadis/vscp-works-qt), [vscp-cli](https://github.com/grodansparadis/vscp-cli), Node-RED and your own programs connect to it.

For VSCP over MQTT there is a sibling server, the [VSCP MQTT daemon](https://github.com/grodansparadis/vscp-mqtt-daemon), that uses the same drivers. See the [repository][vscpTcpIpDaemonLink] for the source, packages and releases.

![The daemon with its clients and drivers](./images/vscpd_overview.svg)

[filename](./bottom_copyright.md ':include')


[vscpTcpIpDaemonLink]: https://github.com/grodansparadis/vscp-tcpip-daemon
[vscpLink]: https://www.vscp.org
