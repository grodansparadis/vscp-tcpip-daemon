# Capacity

How many events the TCP/IP link interface of the VSCP daemon can move, measured with the load tool `vscp-tcp-bench` that comes with the source.

## In short

The daemon serves all TCP/IP clients in one thread, so its limit is what one CPU core can do. On the test machine (an AMD FX-6350 from 2012, slow for each core) it moved:

* about **30 000 events a second** with 8 data bytes from one client to another (`SEND` to a client in `RCVLOOP`), when the sender does not wait for each `+OK` before the next `SEND`,
* about **7 000 events a second** from a client that waits for the `+OK` of each `SEND` (the usual way),
* about **55 000 – 60 000 deliveries a second** when each event goes to ten clients,
* about **10 000 events a second with 64 data bytes** and **2 500 with 400 data bytes**: the size of the data matters, because the events go over the link as text.

The daemon uses about 30 µs of CPU time for an event that comes in and goes to one client, and about 13 µs for each delivery when it goes to many clients. Most of it is the work of turning events into text and back (the GUID and the data bytes), not the handling of the events.

VSCP systems normally send from a few to some hundred events a second, so that is a lot of room. On other machines it scales with the speed of one core. As a rough guide (not measured): a modern desktop or server core does perhaps 2 – 3 times as much, a Raspberry Pi 5 about the same as the test machine, and a Raspberry Pi 4 perhaps a third to a half of it (10 000 – 15 000 small events a second).

For more events a second, use the binary mode ([Binary TCP mode](binary_tcp_mode.md), not measured here) or MQTT: the internal MQTT broker of vscp-mqtt-daemon moved about four times as many events on the same machine.

## Measurements

The daemon built for release from the source (after v26.12.182) on Debian 13, x86_64, with one TCP/IP listener, no drivers and logging at `error`. `vscp-tcp-bench` ran on the same 6-core machine, so the daemon and the load tool shared the CPUs. Events are CLASS1.INFORMATION with 8 data bytes unless the table says otherwise. "1 → 10" is one client that sends and ten clients in `RCVLOOP` that all get every event; *deliveries* count each event each client got. The senders keep up to 50 `SEND` commands on their way before the `+OK` replies come, except where the table says they wait for each `+OK`.

| Test | Result |
| ---- | ------ |
| 1 → 1, 5 000 events a second | all delivered, CPU 27 %, median delay 0.36 ms, 99 % below 6 ms |
| 1 → 1, 10 000 events a second | all delivered, CPU 44 %, median delay 0.5 ms, 99 % below 8 ms |
| 1 → 1, 20 000 events a second | all delivered, CPU 80 %, median delay 0.7 – 1 ms |
| 1 → 1, as fast as possible | 30 000 events a second, CPU 85 – 90 % |
| 1 → 1, waiting for each `+OK` | 7 000 events a second, median delay 0.26 ms |
| 10 → 1, as fast as possible | 15 000 events a second |
| 1 → 10, 2 000 events a second | 20 000 deliveries a second, CPU 44 % |
| 1 → 10, as fast as possible | 55 000 – 60 000 deliveries a second, CPU 85 % |
| 1 → 20, 1 000 events a second | 20 000 deliveries a second, CPU 47 % |
| 1 → 1, 64 data bytes, as fast as possible | 9 000 – 12 000 events a second |
| 1 → 1, 400 data bytes, as fast as possible | 2 300 – 2 900 events a second |

Read them as a guide, not as exact figures: the same test differed by up to 40 % from one run to the next while other programs used the machine, and where the CPU stayed below 100 % the machine or the load tool was the limit.

## Logging in

A login (`PASS`, or the binary login) checks the password with Argon2id (libsodium's interactive limits: about 0.2 s of CPU and 64 MB of memory). Two login threads do this, not the thread that serves the clients, so the other clients do not wait while someone logs in: with a login every 0.2 seconds, a client that sent 1 000 events a second still got them all through, with a median delay of 0.36 ms. The client that logs in gets the reply when its password was checked; commands it sends after `PASS` wait until then.

Two logins are checked at the same time; up to 64 more wait for their turn, and a login beyond that fails (as a wrong password, with the reason `busy` in the [connection statistics](statistics_udp.md)). So many clients that log in at the same time wait longer for their reply, but they do not slow down the clients that are logged in.

Version 26.12.182 and older checked the password in the thread that serves all clients: while a client logged in, all others waited, and with a login every 0.2 seconds the delay of events went from 0.26 ms to 260 ms and a client that sent 1 000 events a second got 600 through.

The 64 MB that a check uses is freed afterwards, but the system's memory allocator often keeps it for the process, so the daemon can show 80 – 100 MB of memory after many logins, from 15 MB at the start.

## When clients can not keep up

Each client has a queue of events for it (20 000 events). A client in `RCVLOOP` gets events from its queue only while less than 256 KB waits to be sent to it. When a client reads slower than its events come, its queue fills, and more events for it are dropped and counted as overruns: the third number in the reply to `STAT`. The client stays connected and gets new events again as soon as it reads. A client that uses `RETR` gets the same 20 000 events kept.

Version 26.12.182 and older sent every event to a client in `RCVLOOP` at once, whether the client read or not: the events waited in the daemon's memory without limit. With a client that stopped reading, the daemon used 140 MB after a minute and more after that, and the sender got only 5 700 events a second through; now it stays at the same memory and the sender keeps its speed.

## Doing the measurement

`vscp-tcp-bench` is built with the tests (not on Windows):

```bash
cmake -S . -B build -DVSCPD_BUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
build/tests/vscp-tcp-bench -p 9598 -u admin -w secret -d 10          # 1 -> 1, as fast as possible
build/tests/vscp-tcp-bench -p 9598 -u admin -w secret -r 5000        # 5 000 events a second
build/tests/vscp-tcp-bench -p 9598 -u admin -w secret -S 10 -W 1     # 1 -> 10, wait for each +OK
build/tests/vscp-tcp-bench -p 9598 -u admin -w secret -b $(pidof vscpd)
```

| Option | Default | Meaning |
| ------ | ------- | ------- |
| -p | 9598 | Port of the daemon on 127.0.0.1 (TCP/IP without TLS). |
| -u, -w | admin, secret | User and password; the user must be allowed to send CLASS1.INFORMATION events. |
| -P | 1 | Clients that send events with `SEND`. |
| -S | 1 | Clients in `RCVLOOP`; each gets every event. |
| -s | 8 | Data bytes of each event (at least 8: the send time). |
| -d | 10 | Seconds to measure, after 2 seconds to warm up. |
| -r | 0 | Events a second for each sender (0: as fast as possible). |
| -W | 50 | `SEND` commands each sender has on their way before the `+OK` replies come (1: wait for each `+OK`). |
| -b | | The daemon's process id: shows its CPU use and memory (Linux). |
| -R | | The receiving clients stop reading while it measures: a test of a slow client. |

It prints the events sent and delivered a second, errors (`-OK` replies), the median and 99 % delay, and the daemon's CPU use and memory. All clients log in before it starts to measure; with many receiving clients that takes a while (two logins are checked at the same time, see [Logging in](#logging-in)).

[filename](./bottom_copyright.md ':include')
