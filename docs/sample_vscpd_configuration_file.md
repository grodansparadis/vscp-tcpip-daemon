# Sample vscpd configuration file

The configuration file the packages install is [install/unix/vscpd.json](https://github.com/grodansparadis/vscp-tcpip-daemon/blob/main/install/unix/vscpd.json) (Linux and macOS) and [install/windows/vscpd.json_windows_distro](https://github.com/grodansparadis/vscp-tcpip-daemon/blob/main/install/windows/vscpd.json_windows_distro) (Windows). It has

* the general settings, the logging and the user `vscp` (password `secret`),
* a Link Protocol listener on `tcp://127.0.0.1:9598`,
* a few drivers, all disabled, to show how drivers are added.

The smallest working configuration is a listener and a user:

```json
{
  "runasuser": "vscp",
  "guid": "FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:00:00:01",
  "tcpip": {
    "interface-address": "tcp://127.0.0.1:9598"
  },
  "remoteuser": [
    {
      "username": "vscp",
      "password": "<the output of vscp-mkpasswd>",
      "privilege": "admin",
      "allowed_remotes": "-0.0.0.0/0,+127.0.0.1",
      "allowed_events": "*:*",
      "filter": "",
      "mask": ""
    }
  ]
}
```

All settings are described in [The configuration file](./configuring_the_vscp_daemon.md), and complete driver examples are in [Driver interfaces](./driver_interfaces.md).

[filename](./bottom_copyright.md ':include')
