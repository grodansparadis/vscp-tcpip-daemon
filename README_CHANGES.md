# Changes in vscp-tcpip-daemon

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## Unreleased

- Version: the month has no leading zero (27.1.x, as vscp-mqtt-daemon; 27.01.208 was the last with one). The month is also a C integer literal in the code, where 08 and 09 are invalid octal, so builds in August and September would have failed. Packages still upgrade in order (dpkg reads 27.1 as 27.01)

## v27.01.208 - 2027-01-02

- VSCP library updated (pinned commit 098e221): event timestamps (`vscp_makeTimeStamp`) are microseconds on all systems (on Linux milliseconds were added to microseconds, on Windows they were seconds); JSON event data must be bytes (0-255), where a larger, negative or fractional value wrapped or was undefined behaviour; dates outside the nanosecond timestamp range (before 1970 in JSON events, after about 2262) are refused

## v26.12.202 - 2026-12-30

- Docs: link to the documentation at the top of the README
- Security fix: a client that had sent `USER` but not yet a correct `PASS` could use the commands of that user (the rights were checked on the user named by `USER`, not on a logged in user). Now such a client is told to log in (`-OK - Need to log in to perform this command.`), and `RESTART` and `SHUTDOWN` also need a logged in user
- Fix: a command name matched any longer word that starts with it (`SENDX` was `SEND`); now a command must be followed by a space, a tab or the end of the line
- Fix: the session id sent at connect had `ffffff` in it for bytes of 0x80 and up (sign extension); it is 64 hexadecimal digits again
- Fix: `runasuser` is fail-closed: an unknown user, or a failed `initgroups()`, `setgid()` or `setuid()`, now stops the daemon at start (before, it logged an error and went on as root). The supplementary groups of root are dropped (`initgroups`). Nothing is done when the daemon already runs as that user
- Fix: `RESTART` stopped the daemon but did not start it again; now it starts again with the same arguments. The signal handlers only set flags (they called `fprintf` and could hang), and a signal before the daemon was set up no longer crashes it
- Fix: the pid file is `/var/run/vscpd.pid` everywhere, and it is removed at exit only if the daemon wrote it (an error before that removed the pid file of a daemon already running)
- Fix: a level I driver whose `CanalBlockingSend` failed lost the event; now it is sent again. A driver that could not be started left its client in the client list, its library loaded and the driver open; now they are removed, closed and unloaded
- Fix: the statistics counted the data size of an event after the event had been sent and freed (use after free), events removed from full driver queues were not freed in full (`vscp_deleteEvent_v2`), the driver count (`getCountDrivers`) and the client and driver descriptions as text (id and flags) were wrong (none is used by a command yet), and the quit flags shared between threads are atomic
- Fix: `src/version.h` tested a different include guard than it defined
- Code: comments for the source files (file overviews, functions, the binary protocol), and license headers for `measurement-command.cpp` and `.h`
- Test: the binary protocol and measurement tests free their connections (no leaks under AddressSanitizer)

- CI: a release workflow (`.github/workflows/release.yml`): a pushed version tag builds everything with the build workflows, checks the checksums and every Debian package (bookworm, trixie and Ubuntu; amd64, arm64, armhf), publishes the release with its section of README_CHANGES.md as the notes, and starts the PDF manual. Run by hand it is a dry run. The build workflows no longer make releases themselves (each made a part of it, without notes)

## v26.12.190 - 2026-12-28

- vscp library b77097bc: VSCP event dates read from JSON and XML were one month late, and the legacy JSON key `vscpObId` is read
- Fix: a client in `RCVLOOP` that read slower than its events came got every event in the daemon's send buffer at once, which grew without limit (140 MB after a minute with a client that did not read, and the sender slowed down). Now the events stay in the client's queue (20 000 events) while 256 KB waits to be sent, and further events are dropped and counted as overruns (`STAT`), as for other clients
- Docs: docs/capacity.md, how many events the TCP/IP interface moves (measured), the cost of a login, and the load tool `vscp-tcp-bench` (tests/bench, built with the tests)
- Test: rcvloop_slow_client (tests/rcvloop)
- Fix: a login no longer makes all other clients wait. The password check (Argon2id, about 0.2 s and 64 MB) ran in the thread that serves all clients; with a login every 0.2 s, events were 260 ms late. Now two login threads check passwords (up to 64 more logins wait, more fail with the reason `busy`), and the client's commands after `PASS` wait for its login. Test: login_threads (tests/login)

## v26.12.182 - 2026-12-26

- Fix: the rights `l2ctrl-events` and `hlo-events` are separate bits: `hlo-events` is 0x00080000 (it was 0x00040000, the same as `l2ctrl-events`). `user` has `l2ctrl-events`, `driver` has both. The internal broker of vscp-mqtt-daemon uses the same bits
- Fix: the text `SEND` command never checked the protocol rights: the conditions could never be true, and the CLASS2.HLO check tested the class number of CLASS2.LEVEL1.PROTOCOL as a right. Now CLASS1.PROTOCOL needs `l1ctrl-events`, CLASS2.PROTOCOL `l2ctrl-events` and CLASS2.HLO `hlo-events`, as in the binary protocol
- Docs: install with apt from the VSCP apt repository, https://apt.vscp.org
- README: install with apt from the VSCP apt repository, https://apt.vscp.org

## v26.12.171 - 2026-12-17

- Build against vscp dedd2a08b (was 1071f20f5): MQTT client clean-session and last-will flags initialised (for drivers built with the same sources), newer class and type definitions, vscp TCP client and MDF fixes

## v26.12.169 - 2026-12-17

- Databases, the same as in the VSCP MQTT daemon and shared with it in /var/lib/vscp: classtypedb (/var/lib/vscp/vscp_events.sqlite3, VSCP class and type tokens) and maindb (/var/lib/vscp/vscp.sqlite3) with the discovery table of every node seen in an event. The settings were in the configuration file but not used. The package installs the class and type database from /usr/share/vscpd/database unless a newer one is in place, and makes /var/lib/vscp owned by vscp so the daemon can create the main database
- Events from a Level I driver with blocking receive (CanalBlockingReceive, e.g. vscpl1drv-can4vscp) had a zero GUID with only the nickname: code meant to check the GUID wrote an empty GUID into every event. They now carry the driver's "guid" from the configuration
- A Level I or Level II driver with no "guid" (all zero) uses the server GUID with the client id in bytes 12-13, as documented, instead of a zero GUID

## v26.12.164 - 2026-12-17

- A Level I driver that fails to open is logged with its name, driver file, configuration string and flags and what to check ("Failed to open driver. Will not use it! %ld [0]" printed a printf placeholder and lost the driver name); the same for Level II drivers, which also no longer leave the library loaded
- Missing optional CANAL functions (CanalBlockingSend, CanalBlockingReceive, CanalGetDriverInfo) are debug messages, not errors
- Manual rewritten around the VSCP Link Protocol server: the introduction, start page and setup page described the daemon as an MQTT bridge and said the Link Protocol server was no longer built in. New page "Drivers you can use" lists the VSCP drivers by purpose (CAN adapters, RS-485, other VSCP servers, Shelly/Tasmota/IKEA, Raspberry Pi hardware, decision matrix, automation, alarms, database, templates) and what each does. New overview diagram
- Manual: the Level II driver API had wrong function names (VSCPBlockingSend/VSCPBlockingReceive for VSCPWrite/VSCPRead) and claimed MQTT/HLO access to the daemon; the driver examples had mqtt sections; the startup switches listed -v twice and a -w that does not exist and missed -s, -r, -u and --console; the file layout, the Windows and macOS setup, the server discovery pages (what the daemon sends every minute) and troubleshooting are corrected; stale pages (MQTT subscriptions, the old web server widgets, the experimental apt repository, the ArchLinux autotools guide) removed
- The Windows packages shipped an XML configuration file from 2016 as vscpd.json, which the daemon cannot read: they now ship a JSON configuration made from the Linux one, with Windows paths (C:\ProgramData\vscp)
- The _docs link in the shipped configuration points to the current manual
- The shipped /etc/vscp/vscpd.json no longer has mqtt sections in the driver entries (left from the VSCP MQTT daemon; vscpd never used them). The configuration manual used MQTT daemon names (mqttvscpd) in the logging examples and said the server name is published to an MQTT server
- Releases get SHA256SUMS-debian-raspberry-pi, the checksums of the Debian and Raspberry Pi packages (bookworm, trixie)

## v26.12.154 - 2026-12-17

- The password-hash tool is renamed vscp-mkpasswd (was mk_password_hash) and has a man page, vscp-mkpasswd(1). It asks for the password twice without showing it (a password on the command line can be seen in the process list and the shell history), reads it from stdin with --stdin, checks a password against a hash with --verify, and has --help and --version. The demo login and MD5 migration code in it is removed
- vscp-mkpasswd makes hashes with the daemon's Argon2id settings (64 MiB): mk_password_hash used 256 MiB, which every login with such a hash needed. The default user's hash in the shipped vscpd.json is made again with these settings (the password is still secret)

## v26.12.152 - 2026-12-17

- The shipped /etc/vscp/vscpd.json had no remoteuser accounts, so no client could log in. It now has the user vscp with the password secret (admin rights, local connections only); change the password after installing
- The packages install mk_password_hash (in /usr/bin), the tool that makes the password hashes for vscpd.json
- The installed daemon did not listen for TCP/IP connections: the shipped /etc/vscp/vscpd.json had an empty tcpip section and vscpd had no default listener. The shipped configuration now listens on tcp://127.0.0.1:9598, and vscpd uses that address (with a warning) when the configuration gives no interface-address
- The Debian package marks /etc/vscp/vscpd.json, mimetypes.xml, vscp.key, hmac.key and /etc/init.d/vscpd as configuration files (RPM: %config(noreplace)), so an upgrade no longer overwrites them
- vscpd no longer crashes (segmentation fault) when it stops because it can not start, for example when the root folder is missing: the control object, which logs when it is deleted, was deleted after the loggers were shut down
- The Debian and RPM packages create the system user and group vscp, the folders the daemon and its drivers need (/var/lib/vscp/vscpd, /var/lib/vscp/drivers/level1, /var/lib/vscp/drivers/level2, /var/log/vscp), give the vscp group read access to the keys and certificates in /etc/vscp, and install, enable and start the systemd service vscpd.service, which runs the daemon as vscp. Removing the package stops and disables the service
- The systemd unit (service/systemd/vscpd.service.in, was in windows/service/systemd and never installed) reads /etc/vscp/vscpd.json (it pointed at the old vscpd.conf), runs vscpd in the foreground, and is Type=notify when the daemon is built with libsystemd
- Logging follows the logging section of the configuration: the rotating log file (file-enable-log, default /var/log/vscp/vscpd.log, its folder is created), syslog and UDP logging were never set up, and the console log level and pattern were ignored. A log file that can not be opened is reported and the daemon goes on without it
- The shipped /etc/vscp/vscpd.json turns syslog and UDP logging off (under systemd the console log already goes to the journal)
- The startup message showed "Version: Version: ..."
- Log lines with printf-style formats (%s, %d, %u) that spdlog printed as they were, for example "errno=%d", now show their values

## v26.12.140 - 2026-12-01

- Build against vscp v26.12.1.3 (was dcc86c52): `vscp_getMeasurementZone()` gives the zone (data byte 1) of CLASS2.MEASUREMENT_STR/FLOAT, it gave the subzone
- The CMake build output committed in cmake/ (227 files: CMakeCache.txt, CMakeFiles/, Makefiles, CPack configs, compile_commands.json) is removed from git and ignored; cmake/Findspdlog.cmake, the one module there, stays
- Removed tests/vscphelper (a copy of the vscp helper library tests from the legacy code; nothing built or ran them here)
- Removed tests/vscphelper/test_vscphelper, a compiled test program that came with the legacy code (nothing builds or runs tests/vscphelper here); it is ignored now
- Linux CI (Ubuntu 22.04 and 24.04) builds and runs the tests before packaging, also the Python binary server suite
- The tlsremote test makes its own self-signed certificate for each run. It used install/certs/tcpip_server.crt and .key, which were removed in 5d7a6b5, so it could not pass
- vscp pinned to dcc86c52 (it was d75d4f5c, 32 commits behind vscp master)
- The CMake build folder cmake-includes/, committed by mistake (1720 files, among them a whole copy of vscp), is removed from git and ignored
- Level II drivers get the GUID from their configuration (`guid`) in `VSCPOpen`, as in vscp-mqtt-daemon. It was all zeros
- Connection statistics over UDP, off by default: `-u host:port` sends a JSON datagram on every client connect and disconnect (address, TLS, duration, bytes and events in/out, user, failed logins). Collector in tools/vscp-stats-collector.py, docs in docs/statistics_udp.md, test in tests/stats_udp

## v26.11.116 - 2026-11-16

- Add `INTERFACE LINK id|guid` to the text protocol: a session can take the identity of a driver or other daemon-side interface. `INTERFACE UNIQUE` works the same way, and `INTERFACE NORMAL` / `INTERFACE CLOSE` restore the session (they used to do nothing and send no reply). New interface type 17 for linked sessions
- Fix the interface type descriptions, which were shifted by one after Level II drivers
- Build against the latest vscp master (d75d4f5c6)
- Man pages: only vscpd(8) is built (with pandoc) and installed. Removed the committed generated pages, the old scripts and the outdated pages for vscpcmd, vscp-mkpasswd, vscpd.conf, vscpd.json, vscp, vscpd-tls and vscpdrivers
- Fix the CI checksum step: readable SHA256SUMS files, bash 3.2 on macOS, and jobs that run in a subfolder
- Add scripts/download-artifacts.sh to download and verify the newest CI build artifacts
- CI writes a SHA256SUMS-<artifact> checksum file into every uploaded build artifact
- Added images (ec73e61)
- chore: update version [version-bot] (c1f6225)
- Use GPL version 2 only in all source notices (8162499)
- chore: update version [version-bot] (17d3b88)
- Added SHA artifacts (9868467)

## v26.11.100 - 2026-11-06

- chore: update version [version-bot] (ee6cf9b)
- chore: update version [version-bot] (8a406bb)
- Fix Windows header include order (e8d2221)
- chore: update version [version-bot] (b0a1689)
- Fix Windows header and macro conflicts (7bfe1af)
- Initial plan (27d42c5)
- chore: update version [version-bot] (489eb7f)
- Now using VSCP 26.11.0.3952 (d7a31db)
- Changed license to GPLv2 due to mongoose usage (414168f)
- Implemented HMAC-authenticated binary frames. (37a5628)
- Using VSCP 26.11.0.3943 (212b3df)
- chore: update version [version-bot] (ced77e1)
- chore: update version [version-bot] (5761d9a)
- Fixed type (8697fad)
- chore: update version [version-bot] (d14042b)
- Bump docker/setup-qemu-action from 3 to 4 (4d3dfe3)
- chore: update version [version-bot] (da952e2)
- chore: update version [version-bot] (c7aa624)
- chore: update version [version-bot] (0b112d3)
- chore: update version [version-bot] (e870dde)
- chore: update version [version-bot] (dedd670)
- Fix macOS workflow dependency setup (2f8dca4)
- Drop unnecessary Mosquitto from macOS build (a027bba)
- Initial plan (adfeaea)
- Initial plan (8678451)
- chore: update version [version-bot] (4e3c5b5)
- Editing (02a6217)
- chore: update version [version-bot] (e07067b)
- Fixed cert folder install (5d7a6b5)
- chore: update version [version-bot] (3d72073)
- Added missing file (a618ce2)
- chore: update version [version-bot] (0e90fc9)
- Hardening keys and the TLS private key now sit in locked memory, client passwords are wiped after checking, and core dumps are disabled. The build is clean and all 5 tests pass, including the text PASS and binary login paths. (10d890a)
- Multi listen added (2114c1b)
- chore: update version [version-bot] (e44e79d)
- Rearranged docs (be3bfbf)
- chore: update version [version-bot] (de478b8)
- Fixed badges (5dc8c80)
- security and command ref. added (4ac0a54)
- chore: update version [version-bot] (4ee3f82)
- Added driver examples (e7cef47)
- chore: update version [version-bot] (5053ebc)
- chore: update version [version-bot] (33bd6d9)
- Fix Pages checkout by removing stale FetchContent gitlinks (3b35034)
- Initial plan (ac96bb1)
- chore: update version [version-bot] (0bf8b5c)
- Initial update of docs (5ad72be)
- chore: update version [version-bot] (140e8cb)
- Debiand and raspberry pi builds added (62502e0)
- chore: update version [version-bot] (092a3b4)
- ...and 97 earlier commits (see `git log`)
