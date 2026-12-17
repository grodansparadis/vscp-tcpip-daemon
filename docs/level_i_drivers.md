# VSCP tcp/ip daemon Level I Drivers

![](./images/level1-driver.png)

This driver type is also called **CANAL** (CAN Abstraction Layer) drivers after the driver API they use. Most of them have no relation to [CAN](https://en.wikipedia.org/wiki/CAN_bus) other than the CANAL API which is used as a least common denominator allowing this type of driver handle many types of busses and devices.

The driver is just a shared library, a .dll (Windows) or a .so (Linux) file with the Level I/CANAL interface exported. The CANAL interface is described in the [CANAL documentation](https://grodansparadis.github.io/vscp-doc-canal). 

Many ready to use Level I drivers are available, most of them for CAN adapters: SocketCAN, CAN4VSCP, SLCAN, PEAK, Vector, IXXAT, SYS TEC, Tiny-CAN, USB2CAN and more. See [Drivers you can use](./available_drivers.md) for the list and what each does. Documentation, usage and install instructions are in each driver's repository.

The good thing with the Level I interface is that you can add the .dll or .so as a driver for use with the VSCP tcp/ip daemon or use the dll/so directly from your own application such as [VSCP Works](https://github.com/grodansparadis/vscp-works-qt), [vscp-cli](https://github.com/grodansparadis/vscp-cli) and the [VSCP Simulator](https://github.com/grodansparadis/vscp-simulator).

The drivers to use with the VSCP tcp/ip daemon is configured in the vscpd.json file ([format for the configuration](./configuring_the_vscp_daemon.md#config-level1-driver)). 

To make your own Level I driver, create a shared library that exports the CANAL interface. Start from the [Level I driver template](https://github.com/grodansparadis/vscpl1drv-template), or from one of the [other Level I drivers](https://github.com/grodansparadis?tab=repositories&q=vscpl1drv).

For Python developers [python-can](https://python-can.readthedocs.io/en/stable/) is a good tool. __Unfortunately__ the CANAL interface is named USB2CAN here but it is there and follows the CANAL spec.

## Add and configure a driver

Go to the repository for the driver and download it and install it.

The configuration for a typical VSCP driver in the vscpd.json file looks like this

```json
{
  "enable" : false,
  "name" : "can4vscp",
  "config" : "/dev/ttyUSB0",
  "flags" : 0,
  "translation" : 2,
  "path" : "/var/lib/vscp/drivers/level1/vscpl1drv-can4vscp.so",
  "guid" : "FF:FF:FF:FF:FF:FF:FF:F5:01:00:00:00:00:00:00:00"
}
```

The settings are documented in the [configuration section](./configuring_the_vscp_daemon.md#config-level1-driver). `config` is the driver's own configuration string (here the serial port of the CAN4VSCP adapter); its format is in the driver's documentation. Leave the last two bytes of the GUID zero: they hold the nickname of each node on the bus.

See [Driver interfaces](./driver_interfaces.md) for a complete example with a SocketCAN bus.

 
[filename](./bottom_copyright.md ':include')
