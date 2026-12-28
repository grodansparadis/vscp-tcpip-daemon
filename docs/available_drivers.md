# Drivers you can use

The daemon itself routes VSCP events between its TCP/IP clients and its drivers. Everything it talks to besides the clients is a driver: a CAN bus, an RS-485 segment, a Shelly relay, a database, a decision matrix or another VSCP server. This page lists the drivers of the VSCP project and what they do, so you can see what the daemon can be used for.

Each driver is its own project, with its own documentation, configuration sample, packages and releases. Follow the link to the driver's repository to install and configure it, then add it to the `drivers` section of `vscpd.json` (see [Driver interfaces](./driver_interfaces.md) for complete examples).

* **Level I drivers** (`vscpl1drv-…`) are [CANAL](https://grodansparadis.github.io/vscp-doc-canal) drivers. They go in `drivers.level1`. The same driver also works in [VSCP Works](https://github.com/grodansparadis/vscp-works-qt), [vscp-cli](https://github.com/grodansparadis/vscp-cli) and the [VSCP Simulator](https://github.com/grodansparadis/vscp-simulator). See [Level I drivers](./level_i_drivers.md).
* **Level II drivers** (`vscpl2drv-…`) work with full Level II events and GUIDs. They go in `drivers.level2`, and each has a JSON configuration file named by `path-config`. See [Level II drivers](./level_ii_drivers.md).

Drivers are installed separately from the daemon. Install them in `/var/lib/vscp/drivers/level1` and `/var/lib/vscp/drivers/level2` on Linux.

## Connect CAN buses and CAN adapters

VSCP Level I runs on CAN (see [VSCP over CAN](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_over_can_can4vscp)). These drivers connect a CAN bus with VSCP nodes, such as the [CAN4VSCP](https://www.grodansparadis.com) modules, to the daemon. Every event on the bus reaches the daemon's clients and other drivers, and events from them reach the bus.

| Driver | What it does |
| ------ | ------------ |
| [vscpl1drv-socketcan](https://github.com/grodansparadis/vscpl1drv-socketcan) | A Linux SocketCAN interface (`can0`, `vcan0`, …): any CAN adapter the Linux kernel supports, also the CAN HATs of the Raspberry Pi. |
| [vscpl2drv-socketcan](https://github.com/grodansparadis/vscpl2drv-socketcan) | The same as a Level II driver, with Level II GUIDs for the nodes. |
| [vscpl1drv-can4vscp](https://github.com/grodansparadis/vscpl1drv-can4vscp) | Adapters that speak the [VSCP serial protocol](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_over_a_serial_channel_rs-232), such as the Frankfurt RS-232 and USB modules (CAN4VSCP). |
| [vscpl1drv-can232](https://github.com/grodansparadis/vscpl1drv-can232) | SLCAN (Lawicel CAN232/CANUSB and compatible) serial CAN adapters. |
| [vscpl1drv-peak](https://github.com/grodansparadis/vscpl1drv-peak) | PEAK-System PCAN adapters (PCAN-Basic, CAN FD). |
| [vscpl1drv-vector](https://github.com/grodansparadis/vscpl1drv-vector) | Vector Informatik CAN interfaces (XL Driver Library, CAN FD). |
| [vscpl1drv-ixxatvc2](https://github.com/grodansparadis/vscpl1drv-ixxatvc2) | IXXAT VCI2 CAN adapters. |
| [vscpl1drv-systeccan](https://github.com/grodansparadis/vscpl1drv-systeccan) | SYS TEC USB-CANmodul adapters. |
| [vscpl1drv-tinycan](https://github.com/grodansparadis/vscpl1drv-tinycan) | Tiny-CAN adapters (MHS Elektronik). |
| [vscpl1drv-usb2can](https://github.com/grodansparadis/vscpl1drv-usb2can) | 8devices USB2CAN adapters. |
| [vscpl1drv-zanthic](https://github.com/grodansparadis/vscpl1drv-zanthic) | Zanthic CAN adapters. |
| [vscpl1drv-virtualcan](https://github.com/grodansparadis/vscpl1drv-virtualcan) | The Qt virtual CAN bus: connect the daemon, VSCP Works and the simulator on one PC without any hardware. |

## Connect RS-485 and other buses

| Driver | What it does |
| ------ | ------------ |
| [vscpl2drv-rs485](https://github.com/grodansparadis/vscpl2drv-rs485) | Bus master of an RS-485/RS-422 segment with VSCP Level I nodes ([VSCP Level I over RS-485](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_level_i_over_rs-485_rs-422)). |
| [vscpl1drv-rs485](https://github.com/grodansparadis/vscpl1drv-rs485) | The same RS-485 bus as a Level I (CANAL) driver. |
| [vscpl2drv-energy-p1](https://github.com/grodansparadis/vscpl2drv-energy-p1) | Reads a smart electricity meter over its P1 port (DSMR 5) and sends its readings (energy, power, voltage, …) as VSCP measurement events. |

## Connect other VSCP servers and networks

The daemon has the VSCP Link Protocol server built in (see [the configuration](./configuring_the_vscp_daemon.md#config-tcpip)). These drivers connect it to other VSCP systems and transports.

| Driver | What it does |
| ------ | ------------ |
| [vscpl2drv-tcpiplink](https://github.com/grodansparadis/vscpl2drv-tcpiplink) | Connects to the VSCP Link Protocol interface of another daemon or of a VSCP node with Ethernet or Wi-Fi (for example the [Blinky demos](https://github.com/grodansparadis/vscp/wiki/Blinky)), and keeps the connection up. Events go both ways, so two daemons, or a daemon and a remote node, act as one system. |
| [vscpl2drv-udp](https://github.com/grodansparadis/vscpl2drv-udp) | Sends and receives Level II events as UDP datagrams ([VSCP over UDP](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_over_udp)), with optional AES encryption. |
| [vscpl2drv-multicast](https://github.com/grodansparadis/vscpl2drv-multicast) | Sends and receives Level II events over IPv4 multicast ([VSCP over multicast](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_over_multicast)). |
| [vscpl2drv-raweth](https://github.com/grodansparadis/vscpl2drv-raweth) | Sends and receives VSCP events in raw Ethernet frames. |
| [vscpl2drv-websocksrv](https://github.com/grodansparadis/vscpl2drv-websocksrv) | A websocket server for the VSCP ws1 and ws2 protocols, and a web server for static pages: web pages and apps (for example with [vscp-js](https://github.com/grodansparadis/vscp-js)) send and receive events through the daemon. |
| [vscpl2drv-websrv](https://github.com/grodansparadis/vscpl2drv-websrv) | A web server with websockets (ws1/ws2) and the VSCP REST interface. |

For MQTT, use the [VSCP MQTT daemon](https://github.com/grodansparadis/vscp-mqtt-daemon). It uses the same drivers and can link to this daemon with vscpl2drv-tcpiplink. ([vscpl2drv-mqtt](https://github.com/grodansparadis/vscpl2drv-mqtt) is not yet ported to the current daemon.)

## Home automation devices

| Driver | What it does |
| ------ | ------------ |
| [vscpl2drv-shelly](https://github.com/grodansparadis/vscpl2drv-shelly) | Shelly relays, plugs, dimmers and energy meters of all generations (Gen1-Gen4): switch them with VSCP events and get their state and measurements as events. |
| [vscpl2drv-tasmota](https://github.com/grodansparadis/vscpl2drv-tasmota) | Relays, plugs, lights and energy meters running the Tasmota firmware. |
| [vscpl2drv-ikea-dirigera](https://github.com/grodansparadis/vscpl2drv-ikea-dirigera) | Matter and Zigbee devices connected to an IKEA Dirigera hub: lights, plugs, blinds, sensors and more. |

## Raspberry Pi and Linux hardware

| Driver | What it does |
| ------ | ------------ |
| [vscpl2drv-rpigpio](https://github.com/grodansparadis/vscpl2drv-rpigpio) | The GPIO pins of a Raspberry Pi or another Linux computer: inputs send events, events set outputs, PWM. |
| [vscpl2drv-wire1](https://github.com/grodansparadis/vscpl2drv-wire1) | 1-Wire temperature sensors (DS18B20 and others) as VSCP measurement events. |
| [vscpl2drv-rpimax6675](https://github.com/grodansparadis/vscpl2drv-rpimax6675) | MAX6675 K-type thermocouple converters on the SPI bus as temperature events. |
| [vscpl2drv-rpilcd](https://github.com/grodansparadis/vscpl2drv-rpilcd) | Shows text and values from VSCP events on an HD44780 character LCD. |
| [vscpl2drv-lmsensors](https://github.com/grodansparadis/vscpl2drv-lmsensors) | Sensor values that are exported as files (lm-sensors) as measurement events. |
| [vscpl2drv-parallel](https://github.com/grodansparadis/vscpl2drv-parallel) | Sets and clears the eight data pins of a PC parallel port with TURN-ON/TURN-OFF events. |

## Logic, automation and alarms

Before version 15 the decision matrix, tables and remote variables were part of the daemon. They are drivers now, and do more than before.

| Driver | What it does |
| ------ | ------------ |
| [vscpl2drv-dm](https://github.com/grodansparadis/vscpl2drv-dm) | A fast decision matrix: when an event matches a row, send an event, write to the log, run a program, call a function in your own library or run a JavaScript. |
| [vscpl2drv-automation](https://github.com/grodansparadis/vscpl2drv-automation) | Events at the right time: sunrise, sunset, twilight, solar noon and the moon, and any event at times of day, relative to the sun ("sunset-15m") or at intervals. |
| [vscpl2drv-alarm](https://github.com/grodansparadis/vscpl2drv-alarm) | Sends e-mail, Telegram, Signal, SMS or webhooks (Home Assistant, ntfy, Slack, Discord, …) when a measurement is out of bounds, an event comes too often, or does not come at all. |
| [vscpl2drv-llm](https://github.com/grodansparadis/vscpl2drv-llm) | Talk to the system in plain language through a local language model (Ollama, llama-server): ask how things are, give commands, make rules from a sentence and get reports. Only configured actions are done, and rules run without the model. |
| [vscpl2drv-variable](https://github.com/grodansparadis/vscpl2drv-variable) | Keeps measurements in variables that other nodes can read over the VSCP register protocol. |
| [vscpl2drv-table](https://github.com/grodansparadis/vscpl2drv-table) | Keeps measurement values in tables (SQLite) and answers questions about them: statistics over a time range (min, max, mean, median, …) and per hour or day values for diagrams. |

## Store and log events

| Driver | What it does |
| ------ | ------------ |
| [vscpl2drv-db](https://github.com/grodansparadis/vscpl2drv-db) | Saves events in SQLite, PostgreSQL, MariaDB/MySQL or Microsoft SQL Server, with measurement values and units in their own columns. |
| [vscpl2drv-logger](https://github.com/grodansparadis/vscpl2drv-logger) | Logs Level II events to a file as text, XML or JSON, with a filter. |
| [vscpl1drv-logger](https://github.com/grodansparadis/vscpl1drv-logger) | Logs Level I events to a text file. |
| [vscpl1drv-syslog](https://github.com/grodansparadis/vscpl1drv-syslog) | Writes Level I events to syslog. |

## Write your own driver

| Project | What it is |
| ------- | ---------- |
| [vscpl2drv-template](https://github.com/grodansparadis/vscpl2drv-template) | A complete, working Level II driver to start from: the whole API, configuration, a worker thread, build and packaging for Linux, Windows and macOS. |
| [vscpl1drv-template](https://github.com/grodansparadis/vscpl1drv-template) | The same for a Level I (CANAL) driver. |
| [VSCP Simulator](https://github.com/grodansparadis/vscp-simulator) | Simulated VSCP nodes (for example a Blinky node) to test drivers and configurations without hardware. It connects to the daemon's Link Protocol server. |

The interfaces are described in [Level I drivers](./level_i_drivers.md) and [Level II drivers](./level_ii_drivers.md). The list of all VSCP repositories is on [GitHub](https://github.com/grodansparadis?tab=repositories&q=vscpl).

[filename](./bottom_copyright.md ':include')
