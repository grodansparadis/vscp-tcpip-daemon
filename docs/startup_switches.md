# Startup switches

## Command line switches

```
vscpd [-s] [-c config-file] [-r root-folder] [-k key] [-u host:port] [-d flags] [-h] [-v] [-g]
```

| Switch | Description |
| :----: | ----------- |
| -h | Show the switches and what they do. |
| -v | Print the version of the daemon. |
| -g | Print the license notice (GPL-2.0). |
| -s | Standalone: run in the foreground and do not become a background daemon (stop it with Ctrl+C). The systemd service starts the daemon with `-s`, as systemd keeps it in the background. Without `-s` the daemon detaches from the terminal and writes its process id to `/var/run/vscpd.pid`. |
| -c *file* | The configuration file. **Default:** `/etc/vscp/vscpd.json` (Linux, macOS), `c:\ProgramData\vscp\vscpd.json` (Windows). See [The configuration file](./configuring_the_vscp_daemon.md). |
| -r *folder* | The root folder of the daemon, where it keeps its data (the databases are set in the configuration file). **Default:** `/var/lib/vscp/vscpd/` (Linux, macOS), `c:\ProgramData\vscp\vscpd\` (Windows). |
| -k *key* | The 256-bit system key, as 64 hexadecimal characters, used for encryption and decryption. The `vscpkey` setting in the configuration file can name a file with the key instead. |
| -u *host:port* | Send connection statistics as JSON over UDP to a collector (`[address]:port` for IPv6). Can be given more than once. Off by default. See [Connection statistics over UDP](./statistics_udp.md). |
| -d *flags* | Debug flags, hexadecimal (0x…) or decimal. |
| --console | Windows only: run in the console instead of as a Windows service. |

## Examples

Run in the foreground as the `vscp` user, as the service does, to see what the daemon does at startup:

```bash
sudo systemctl stop vscpd
sudo -u vscp /usr/sbin/vscpd -s -c /etc/vscp/vscpd.json -r /var/lib/vscp/vscpd
```

Run with a configuration file in the current folder and send connection statistics to a collector on the same machine:

```bash
vscpd -s -c ./vscpd.json -u 127.0.0.1:9700
```

## Windows

On Windows the program is `tcpip-vscpd.exe`. Started without `-s`, `--console`, `-h`, `-v` or `-g`, it runs as the Windows service `tcpip-vscpd`. The installer puts the configuration in the `etc\vscp` folder of the install folder. Copy it to `C:\ProgramData\vscp\vscpd.json` (the default), or give its path with `-c`.

Create the service once, from a console run as administrator (with your install folder):

```bat
sc create tcpip-vscpd binPath= "\"<install folder>\sbin\tcpip-vscpd.exe\" -c C:\ProgramData\vscp\vscpd.json" start= auto
sc start tcpip-vscpd
```

To run it in a console instead, for example to try a configuration:

```bat
tcpip-vscpd.exe --console -c C:\ProgramData\vscp\vscpd.json
```

[filename](./bottom_copyright.md ':include')
