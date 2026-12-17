# Files and directory structure

The daemon installs its files in the folders the [Linux file system standard](https://refspecs.linuxfoundation.org/fhs.shtml) asks for. The folders changed from version 14.

## Folders on Linux

| Folder or file | Content |
| -------------- | ------- |
| /usr/sbin/vscpd | The daemon. |
| /usr/share/vscpd/database/vscp_events.sqlite3 | The class and type database as it was when the package was built. |
| /usr/bin/vscp-mkpasswd | The tool that makes the password hash for a user (see [Security and TLS](./security_tls.md)). |
| /usr/share/man/man8/vscpd.8, /usr/share/man/man1/vscp-mkpasswd.1 | The man pages. |
| /lib/systemd/system/vscpd.service | The systemd service. The daemon runs as the user and group **vscp**. |
| /etc/vscp/vscpd.json | The configuration file (see [The configuration file](./configuring_the_vscp_daemon.md)). An upgrade keeps your changes. |
| /etc/vscp/vscp.key, /etc/vscp/hmac.key | The system key and the HMAC key. Readable by root and the vscp group only. |
| /etc/vscp/certs | Your TLS certificates and keys (see [Security and TLS](./security_tls.md)). Readable by root and the vscp group only. |
| /var/lib/vscp/vscp_events.sqlite3 | The VSCP class and type database (`classtypedb`), shared with the VSCP MQTT daemon. The package installs it from /usr/share/vscpd/database unless the file here is newer. |
| /var/lib/vscp/vscp.sqlite3 | The main database (`maindb`) with the discovery table, shared with the VSCP MQTT daemon. The daemon creates it. |
| /var/lib/vscp/vscpd | The home of the daemon (the root folder, `-r`). Owned by vscp. |
| /var/lib/vscp/drivers/level1 | Level I drivers (`vscpl1drv-…`). |
| /var/lib/vscp/drivers/level2 | Level II drivers (`vscpl2drv-…`). Their configuration files are often in /var/lib/vscp/vscpd or /etc/vscp. |
| /var/log/vscp | Log files, `vscpd.log` by default. Owned by vscp. |
| /var/run/vscpd.pid | The process id, when the daemon is started without `-s` (see [Startup switches](./startup_switches.md)). |

The drivers are installed by their own packages. Other VSCP software, such as [vscpl2drv-websocksrv](https://github.com/grodansparadis/vscpl2drv-websocksrv), keeps its files under /var/lib/vscp too.

## Windows and macOS

The Windows installer and zip, and the macOS tar.gz, have the same layout below the install folder: `sbin` (the daemon, `tcpip-vscpd.exe` on Windows), `bin` (vscp-mkpasswd) and `etc/vscp` (the configuration, keys and certificates). On Windows the default configuration file is `C:\ProgramData\vscp\vscpd.json` and the default root folder `C:\ProgramData\vscp\vscpd\`.

[filename](./bottom_copyright.md ':include')
