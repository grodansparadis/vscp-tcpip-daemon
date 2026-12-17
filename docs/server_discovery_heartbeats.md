# Hearbeats and announcements

A level I node sends [CLASS1.INFORMATION, Type=9, node heartbeats](http://docs.vscp.org/spec/latest/#/./class1.information?id=type9-0x09-node-heartbeat) on the segment it is connected to.  

A level II node sends [CLASS2.INFORMATION, Type=2, Level II Node Heartbeat](http://docs.vscp.org/spec/latest/#/./class2.information?id=type2-0x02-level-ii-node-heartbeat)

A level II node in addition sends [CLASS2.PROTOCOL, Type=20, High end server/service capabilities](http://docs.vscp.org/spec/latest/#/./class2.protocol?id=type20-0x14-high-end-serverservice-capabilities) on the multicast announce channel.

A level II node, like the VSCP server, that act as a gateway for other nodes send [CLASS2.Information, Type=3, Level II Proxy Node Heartbeat](http://docs.vscp.org/spec/latest/#/./class2.information?id=type3-0x03-level-ii-proxy-node-heartbeat).

## What the VSCP tcp/ip daemon sends

Every minute (and once when it starts) the daemon sends these events to its clients and drivers, from its own GUID (`guid` in the [configuration](./configuring_the_vscp_daemon.md#config-general-guid)):

* [CLASS1.INFORMATION, Type=9, Node heartbeat](https://grodansparadis.github.io/vscp-doc-spec/#/./class1.information?id=type9),
* [CLASS2.INFORMATION, Type=2, Level II node heartbeat](https://grodansparadis.github.io/vscp-doc-spec/#/./class2.information?id=type2), with the server name (`servername`),
* [CLASS1.PROTOCOL, Type=1, Segment controller heartbeat](https://grodansparadis.github.io/vscp-doc-spec/#/./class1.protocol?id=type1),
* [CLASS2.PROTOCOL, Type=20, High end server/service capabilities](https://grodansparadis.github.io/vscp-doc-spec/#/./class2.protocol?id=type20), with the server name and what it can do.

A client that logs in sees the daemon within a minute. Through a driver such as [vscpl2drv-multicast](https://github.com/grodansparadis/vscpl2drv-multicast) or [vscpl2drv-udp](https://github.com/grodansparadis/vscpl2drv-udp) the same events reach the network.

[filename](./bottom_copyright.md ':include')
