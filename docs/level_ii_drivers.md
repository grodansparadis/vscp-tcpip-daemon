# Level II Drivers

![](./images/level2-driver.png)

Level II drivers have a very simple API and extend what the daemon can do. They connect hardware (a CAN bus, an RS-485 segment, Shelly relays, a smart meter, the GPIO pins of a Raspberry Pi) or add functions (a decision matrix, automation, alarms, a database, links to other VSCP servers). See [Drivers you can use](./available_drivers.md) for the list.

Level II drivers have these advantages over Level I drivers:

* They always use the Level II event format: 16-bit class and type, up to 512 data bytes, and the full GUID. There is no need to translate between the GUIDs of the nodes and nicknames.
* Their configuration is a file of their own (normally JSON), so they can have as many settings as they need.
* They can be **HLO aware**: a driver can take [High Level Object](https://grodansparadis.github.io/vscp-doc-spec/#/./class2.hlo) events addressed to it as commands, for example to list or enable rows, or to read its configuration again without a restart of the daemon.

A Level II driver is a shared library, a .dll (Windows), .so (Linux) or .dylib (macOS), that exports the functions below. They look like the CANAL functions of a Level I driver but take Level II events.

## Add and configure a driver

Download and install the driver from its repository (see [Drivers you can use](./available_drivers.md)).

The entry for a Level II driver in `drivers.level2` of `vscpd.json` looks like this:

```json
{
    "enable" : true,
    "name" : "tcpiplink",
    "path-driver" : "/var/lib/vscp/drivers/level2/vscpl2drv-tcpiplink.so",
    "path-config" : "/var/lib/vscp/vscpd/tcpiplink.json",
    "guid" : "FF:FF:FF:FF:FF:FF:FF:F5:02:00:00:00:00:00:00:00"
}
```

The settings are documented in the [configuration section](./configuring_the_vscp_daemon.md#config-level2-driver). The file `path-config` names is the driver's own configuration, documented with the driver; most drivers come with a sample. See [Driver interfaces](./driver_interfaces.md) for complete examples.

## Creating your own driver

To make a Level II driver, create a shared library that exports the Level II API below. Start from the [Level II driver template](https://github.com/grodansparadis/vscpl2drv-template): a complete, working driver with configuration, a worker thread and build and packaging for Linux, Windows and macOS. The [VSCP driver interfaces](https://grodansparadis.github.io/vscp-doc-spec/#/./vscp_driver_interfaces) in the specification describe the API too.

The daemon

* calls `VSCPOpen` when it starts, with the `path-config` and `guid` of the driver entry,
* calls `VSCPRead` in a loop with a timeout of 500 ms, and sends every event it gets to the clients and the other drivers,
* calls `VSCPWrite` with a timeout of 300 ms for every event from the clients and the other drivers, and tries again later if it fails,
* calls `VSCPClose` when it stops.

## VSCP Level II API

## VSCPOpen

```c
long VSCPOpen(const char *pPathConfig,
              const unsigned char *pguid);
```

Start the driver and give it some initial configuration data which itself reads from the configuration file. The supplied guid must be unique.

### pPathConfig
Path to a configuration file. Usually this file is in JSON or XML format but the driver maker can freely do this select a configuration file format.

### pguid
Pointer to the 16 bytes of the driver's GUID (the `guid` of the driver entry). It must be unique.

### return
A handle to the opened interface, or zero if the driver could not be started.


## VSCPClose

```c
int VSCPClose( long handle );
```
Close a driver interface.

### handle
A valid handle received from a successful call to VSCPOpen.

### return
VSCP_ERROR_SUCCESS if successful otherwise one of the error codes defined in [vscp.h](https://github.com/grodansparadis/vscp/blob/master/src/vscp/common/vscp.h)

## VSCPWrite

```c
int VSCPWrite(long handle,
              const vscpEvent *pEvent,
              unsigned long timeout);
```


Send an event while blocking for 'timeout' milliseconds (forever if timeout=0). 

### handle
A valid handle received from a successful call to VSCPOpen.

### pEvent
A pointer to a VSCP event as defined in [vscp.h](https://github.com/grodansparadis/vscp/blob/master/src/vscp/common/vscp.h). The driver copies the event so the caller is free to reuse the memory after the call.

### timeout
Time to block in milliseconds if the event can't be sent. If timeout is set to zero it should block for ever.

### return
VSCP_ERROR_SUCCESS if successful otherwise one of the error codes defined in [vscp.h](https://github.com/grodansparadis/vscp/blob/master/src/vscp/common/vscp.h)

## VSCPRead

```c
int VSCPRead(long handle,
             vscpEvent *pEvent,
             unsigned long timeout);
```


Blocking receive of an event. Blocks for 'timeout' milliseconds and forever if timeout=0. 

### handle
A valid handle received from a successful call to VSCPOpen.

### pEvent
A pointer to a VSCP event as defined in [vscp.h](https://github.com/grodansparadis/vscp/blob/master/src/vscp/common/vscp.h). The caller allocates the event; the driver fills it in and allocates its data (`pdata`), which the caller frees.

### timeout
Time to block in milliseconds if no event is received. If timeout is set to zero it should block for ever.

### return
VSCP_ERROR_SUCCESS if successful otherwise one of the error codes defined in [vscp.h](https://github.com/grodansparadis/vscp/blob/master/src/vscp/common/vscp.h)

## VSCPGetVersion

```c
unsigned long VSCPGetVersion( void ) 
```

Fetch the version of the driver.

### return
The version of the driver as an unsigned long, packed as

```c
unsigned long ver = MAJOR_VERSION << 24 |
                        MINOR_VERSION << 16 |
                        RELEASE_VERSION << 8 |
                        BUILD_VERSION;
```


## VSCPGetVendorString

```c
const char *VSCPGetVendorString(void)
```

Optional. A text that tells who made the driver. The daemon does not need it.

[filename](./bottom_copyright.md ':include')

