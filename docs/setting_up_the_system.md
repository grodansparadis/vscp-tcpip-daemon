# Setting up the System

The VSCP tcp/ip daemon is easy to set up: install the package, connect to it, and add the drivers you need. Nothing else is needed: the daemon has its own [VSCP Link Protocol](./introduction.md#the-vscp-link-protocol) server, and clients connect to it directly.

Packages for every platform are on the [releases page](https://github.com/grodansparadis/vscp-tcpip-daemon/releases), each with SHA256SUMS to check the download, and the manual as PDF.

## Setting up the system on Linux

### Installing with apt (recommended)

Released packages (`vscp-tcpip-daemon`) are served by the signed VSCP apt repository
[apt.vscp.org](https://apt.vscp.org), for Debian and Raspberry Pi OS (bookworm and trixie) and Ubuntu (jammy and noble).
Add the repository once:

```bash
curl -fsSL https://apt.vscp.org/vscp-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/vscp-archive-keyring.gpg >/dev/null
. /etc/os-release
echo "deb [signed-by=/usr/share/keyrings/vscp-archive-keyring.gpg] https://apt.vscp.org/ $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/vscp.list
sudo apt update
```

then install with

```bash
sudo apt install vscp-tcpip-daemon
```

and `sudo apt upgrade` brings new releases. Not every release is built for
every distribution and architecture: if apt does not find the package or the
newest version, take it from the
[releases page](https://github.com/grodansparadis/vscp-tcpip-daemon/releases). See the
[VSCP apt repository](https://github.com/grodansparadis/vscp/wiki/VSCP-apt-repository) wiki page for more.

### Installing from binary package (preferred install method)

The daemon comes as Debian packages for Debian and Ubuntu PCs (amd64) and for Raspberry Pi OS (arm64 for the 64-bit system, armhf for the 32-bit one), for Debian bookworm and trixie. You find them on the [releases page](https://github.com/grodansparadis/vscp-tcpip-daemon/releases). Download the one for your system and install it with

```bash
sudo apt install ./vscp-tcpip-daemon_<version>_<bookworm or trixie>_<amd64, arm64 or armhf>.deb
```

(with the name of the file you downloaded). The package

* creates the system user and group **vscp**, which the daemon runs as,
* creates the folders the daemon and its drivers use: `/var/lib/vscp` (the databases the daemon shares with the VSCP MQTT daemon), `/var/lib/vscp/vscpd` (the daemon's home), `/var/lib/vscp/drivers/level1` and `/var/lib/vscp/drivers/level2` (drivers) and `/var/log/vscp` (logs),
* gives the vscp group read access to the keys and certificates in `/etc/vscp` (they are not readable by other users),
* installs the systemd service `vscpd.service`, enables it so the daemon starts at boot, and starts it.

Check that it runs with

```bash
systemctl status vscpd
journalctl -u vscpd
```

The daemon also logs to `/var/log/vscp/vscpd.log` (set by `file-path` in the `logging` section of the configuration). The file is rotated at 5 MB and 7 files are kept.

The daemon listens for VSCP link protocol connections on port 9598 of the local machine only (`telnet localhost 9598`). To accept connections from other machines, change `interface-address` in the `tcpip` section, for example to `tcp://0.0.0.0:9598`, and preferably use TLS (`tls://`, see [Security and TLS](./security_tls.md)). An upgrade of the package keeps your edited configuration and keys.

A new installation has one user, `vscp` with the password `secret`. It has full rights and may only connect from the local machine:

```
telnet localhost 9598
user vscp
pass secret
```

Change the password: run `vscp-mkpasswd`, type the new password twice, put the output (it starts with `$argon2id$`) in the `password` field of the user in the `remoteuser` section of `/etc/vscp/vscpd.json`, and restart the daemon. See [Security and TLS](./security_tls.md) for more users and their rights.

The configuration is in `/etc/vscp/vscpd.json`. After a change, restart the daemon with `sudo systemctl restart vscpd`. To run it by hand instead (for example to see what it does at startup), stop the service and start it in the foreground as the vscp user:

```bash
sudo systemctl stop vscpd
sudo -u vscp /usr/sbin/vscpd -s -c /etc/vscp/vscpd.json
```

Removing the package stops and disables the service. The vscp user, the configuration and the data in `/var/lib/vscp` are kept.

That's it. Next, add the [drivers](./available_drivers.md) you need (see [Driver interfaces](./driver_interfaces.md)) and read about [the configuration file](./configuring_the_vscp_daemon.md).

### Other Linux distributions

For Ubuntu 22.04 and 24.04 there are also `.deb` and `.rpm` packages, and a `.tar.gz` with the files. On other distributions, [build from source](building.md).

### Building binaries from source

See [Building from source](building.md) for the dependencies, CMake commands, tests, and platform-specific build instructions.

## Setting up the system on Raspberry Pi

The [Raspberry Pi](https://www.raspberrypi.com/) is a perfect match for VSCP. Install the package for Raspberry Pi OS as above: `arm64` for the 64-bit system, `armhf` for the 32-bit one, for bookworm or trixie. The [Raspberry Pi drivers](./available_drivers.md#raspberry-pi-and-linux-hardware) give the daemon the GPIO pins, 1-Wire sensors, thermocouples and LCDs of the Pi, and a CAN HAT with [vscpl1drv-socketcan](https://github.com/grodansparadis/vscpl1drv-socketcan) connects a CAN bus.

See also [Raspberry Pi restart and watchdog](./appendix-raspberry-pi-restart-and-watchdog.md).

## Setting up the system on Windows

Install with the installer (`vscp-tcpip-daemon-<version>-win64.exe`) or unpack the zip (`…-win64.zip`). The program is `sbin\tcpip-vscpd.exe`, with `bin\vscp-mkpasswd.exe` and a configuration in `etc\vscp\vscpd.json`. It runs as a Windows service or in a console: see [Startup switches](./startup_switches.md#windows).

## Setting up the system on macOS

The macOS package is a tar.gz for Apple silicon (arm64), `vscp-tcpip-daemon-<version>-Darwin.tar.gz`, on the [releases page](https://github.com/grodansparadis/vscp-tcpip-daemon/releases). It holds

* `sbin/vscpd`, the daemon,
* `bin/vscp-mkpasswd`, the password hash tool,
* `etc/vscp/`, the configuration file `vscpd.json`, the keys `vscp.key` and `hmac.key`, and a folder for TLS certificates.

The steps below install it in the same folders as on Linux and run it as your own user, which is the simplest on a Mac.

### 1. Install the libraries

The daemon uses libraries from [Homebrew](https://brew.sh). Install them with

```bash
brew install expat curl openssl@4 libsodium
```

The package is built with the Homebrew libraries of its time. `otool -L sbin/vscpd` shows the ones a package needs; if Homebrew has moved on to a new major version (for example of OpenSSL), install the version listed there.

### 2. Download, check and unpack

Download the tar.gz and `SHA256SUMS-tgz-macos` from the release, check the download and unpack it:

```bash
shasum -a 256 -c SHA256SUMS-tgz-macos
tar xzf vscp-tcpip-daemon-<version>-Darwin.tar.gz
cd vscp-tcpip-daemon-<version>-Darwin
```

The programs are not signed by Apple. If you downloaded with a web browser, remove the quarantine flag, or macOS refuses to start them:

```bash
xattr -dr com.apple.quarantine .
```

### 3. Install the files

```bash
sudo mkdir -p /usr/local/sbin /usr/local/bin /etc/vscp
sudo cp sbin/vscpd /usr/local/sbin/
sudo cp bin/vscp-mkpasswd /usr/local/bin/
sudo cp -Rn etc/vscp/ /etc/vscp/
sudo mkdir -p /var/lib/vscp/vscpd /var/lib/vscp/drivers/level1 /var/lib/vscp/drivers/level2 /var/log/vscp
sudo chown -R "$(whoami)" /var/lib/vscp /var/log/vscp /etc/vscp/vscp.key /etc/vscp/hmac.key /etc/vscp/certs
```

`cp -n` does not overwrite a configuration you already have. The last line lets the daemon, run as you, write its data and logs and read its keys. The keys stay readable by you only.

### 4. Configure

Edit `/etc/vscp/vscpd.json` (with `sudo`):

* Set `"runasuser": ""`. There is no `vscp` user on a Mac, and the daemon runs as you.
* Change the default password of the user `vscp`: run `vscp-mkpasswd`, type the new password twice, and put the output (it starts with `$argon2id$`) in the `password` field of the user in `remoteuser`.
* The daemon listens on `tcp://127.0.0.1:9598`, this Mac only. To accept connections from other machines, see [interface-address](./configuring_the_vscp_daemon.md#config-tcpip-interface-address).

### 5. Start and test

Start the daemon in the foreground:

```bash
vscpd -s -c /etc/vscp/vscpd.json -r /var/lib/vscp/vscpd
```

In another terminal, connect with `nc` (macOS has no telnet) and log in:

```bash
nc localhost 9598
user vscp
pass secret
```

`+OK` after `pass` means you are in. Type `help` for the commands, or see the [command reference](./tcpip_link_commands.md). Stop the daemon with Ctrl+C. Its log is in `/var/log/vscp/vscpd.log`.

### 6. Start it at login (optional)

To start the daemon when you log in and restart it if it stops, save this as `~/Library/LaunchAgents/org.vscp.vscpd.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>org.vscp.vscpd</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/sbin/vscpd</string>
    <string>-s</string>
    <string>-c</string>
    <string>/etc/vscp/vscpd.json</string>
    <string>-r</string>
    <string>/var/lib/vscp/vscpd</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>/var/log/vscp/vscpd.stderr.log</string>
</dict>
</plist>
```

and load it:

```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.vscp.vscpd.plist
```

`launchctl bootout gui/$(id -u)/org.vscp.vscpd` stops it again. `launchctl print gui/$(id -u)/org.vscp.vscpd` shows its state.

### Drivers on macOS

On macOS drivers are `.dylib` files, often with a `lib` prefix (for example `libvscpl2drv-automation.dylib`). Put them in `/var/lib/vscp/drivers/level1` or `/var/lib/vscp/drivers/level2`, and in `vscpd.json` give their full name in `path` (Level I) or `path-driver` (Level II): the sample entries end in `.so`, the Linux name. See [Drivers you can use](./available_drivers.md) for the drivers that are made for macOS too.

## Tools to work with the daemon

* `telnet` or `nc`: connect to port 9598 and type [Link Protocol commands](./tcpip_link_commands.md). The quickest way to see that the daemon works.
* [VSCP Works](https://github.com/grodansparadis/vscp-works-qt): see the events, send events, and configure nodes over their registers and MDF.
* [vscp-cli](https://github.com/grodansparadis/vscp-cli): VSCP from the command line and in scripts.
* [VSCP Simulator](https://github.com/grodansparadis/vscp-simulator): a simulated VSCP node (for example a Blinky) that connects to the daemon, so you can try everything without hardware.
* [Node-RED](https://github.com/grodansparadis/node-red-contrib-vscp-tcp): VSCP Link Protocol nodes for Node-RED flows.
* Libraries for your own programs: [C/C++](https://github.com/grodansparadis/vscp-helper-lib), [Python](https://github.com/grodansparadis/pyvscp), [JavaScript/node.js](https://github.com/grodansparadis/node-vscp-tcp).

[filename](./bottom_copyright.md ':include')
