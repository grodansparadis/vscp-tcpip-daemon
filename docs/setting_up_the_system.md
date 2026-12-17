# Setting up the System

The VSCP tcp/ip daemon is easy to setup. Just install the server and then configure the drivers you want to use. It is recommended to set up a local MQTT broker also but one can use one of the [public MQTT brokers](https://mntolia.com/10-free-public-private-mqtt-brokers-for-testing-prototyping/) for testing. Mosquitto is a very populöar choice that we recommend.

## Setting up the system on Linux

To install the VSCP tcp/ip daemon on Linux/Unix you need to install the binary package or build the system from source. The build process is simple and it usually don't give any problems. You can find the latest binaries and source files [here](https://github.com/grodansparadis/vscp/releases)

### Installing from binary package (preferred install method)

The daemon comes as Debian packages for Debian and Ubuntu PCs (amd64) and for Raspberry Pi OS (arm64 for the 64-bit system, armhf for the 32-bit one), for Debian bookworm and trixie. You find them on the [releases page](https://github.com/grodansparadis/vscp-tcpip-daemon/releases). Download the one for your system and install it with

```bash
sudo apt install ./vscp-tcpip-daemon_<version>_<bookworm or trixie>_<amd64, arm64 or armhf>.deb
```

(with the name of the file you downloaded). The package

* creates the system user and group **vscp**, which the daemon runs as,
* creates the folders the daemon and its drivers use: `/var/lib/vscp/vscpd` (the daemon's home and databases), `/var/lib/vscp/drivers/level1` and `/var/lib/vscp/drivers/level2` (drivers) and `/var/log/vscp` (logs),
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

Change the password: make a hash of the new one with `mk_password_hash 'new-password'`, put the output (it starts with `$argon2id$`) in the `password` field of the user in the `remoteuser` section of `/etc/vscp/vscpd.json`, and restart the daemon. See [Security and TLS](./security_tls.md) for more users and their rights.

The configuration is in `/etc/vscp/vscpd.json`. After a change, restart the daemon with `sudo systemctl restart vscpd`. To run it by hand instead (for example to see what it does at startup), stop the service and start it in the foreground as the vscp user:

```bash
sudo systemctl stop vscpd
sudo -u vscp /usr/sbin/vscpd -s -c /etc/vscp/vscpd.json
```

Removing the package stops and disables the service. The vscp user, the configuration and the data in `/var/lib/vscp` are kept.

Thats it! You can start to work with VSCP.

Now read the section about configuring your system.

### Private Debian package repository - Experimental

**Note:** Use only for testing for now!!!!

The VSCP project also have a private package repository which currently is experimental. The repository holds files for amd64/i385/armhf that should work on all debian derived systems such as Ubuntu and Raspbian as well as on Debian itself. The repository holds all drivers, the VSCP tcp/ip daemon and many other packages.

To use it you must add a signing key to your apt install system. You do this with

```
curl -s http://apt.vscp.org/apt.vscp.org.gpg.key | sudo apt-key add -
```

then add (replace 'buster' with code name for your system (get code name with 'lsb_release -c'))

```
deb http://apt.vscp.org/debian buster main
```

to the file

```
/etc/apt/sources.list
```

After the setup you can install with

```
sudo apt update
sudo apt install vscpd
```

and upgrades will be handled for you.


### Building binaries from source

See [Building from source](building.md) for current dependencies, CMake
commands, tests, and platform-specific build instructions.

----


## Setting up the system on Rasperry Pi

The [Raspberry Pi](https://www.raspberrypi.org/) is a very nice single board computer and a perfect match for VSCP & Friends. __The VSCP tcp/ip daemon should work on all Raspberry Pi's except the RPi1 with 256 MB memory where the SSL lib probably fails due to out of memory.__ 

If the startup script does not work or if you experience other startup problems you may need to update the firmware of your Raspberry Pi with **rpi-update**

VSCP & Friends has been tested and works very well on Raspberry Pi. 

The setup is the same as on other Unix systems so the instructions to [setup VSCP & Friends on a Linux system](./setting_up_the_system_on_linux.md) can be used. 



## Setting up the system on Beaglebone

[Beaglebone](https://beagleboard.org/bone) is a very nice board and VSCP & Friends is a perfect match for it if you are using distributions based on Debian wheezy or later.

VSCP & Friends has been tested and works very well on Beaglebone Black. The setup is the same as on other Unix systems so the instructions to [setup VSCP & Friends on a Unix system](./setting_up_the_system_on_linux.md) can be used.


## Setting up the system on Windows

The daemon can be built for Windows. See [Building from source](building.md)
for the supported Visual Studio and vcpkg setup.

### Compile and run on Windows

Follow the Windows build instructions in [Building from source](building.md).

#### Run as sercice
  * http://nssm.cc/
  * https://github.com/winsw/winsw/
  * https://github.com/kflu/serman
  * https://stackoverflow.com/questions/3582108/create-windows-service-from-executable


## Setting up the system on MacOS

t.b.d.

### Related Links


*  opkg package manager - https://wiki.openwrt.org/doc/techref/opkg
*  Reflashing - http://circuitco.com/support/index.php?title=Updating_The_Software
*  Setting up CAN - https://github.com/digitalbond/canbus-beaglebone
*  Testing CAN - https://groups.google.com/forum/#!msg/beagleboard/MLJFSCh_J-w/fX1r6E_AvIoJ
* http://e2e.ti.com/support/arm/sitara_arm/f/791/t/154560.aspx?pi69795=2
*  Touch screen - http://www.carcomputer.co.uk/index.php?/monitors/hdmi-monitors/lilliput-fa1011-np/c/t-10.1-hdmi-touch-screen-monitor
*  


 
## Getting VSCPD working on an embedded ArchLinuxArm system

ArchLinux is a light-weight Linux distribution which provides a minimalistic framework to start with and gives the user full control on what he wants to do.
More information on ArchLinux: https://www.archlinux.org/

ArchLinuxArm is the port of ArchLinux packages to popular ARM devices and boards. The minimalistic nature of Arch makes it an excellent candidate to run on embedded devices.
More information on ArchLinuxArm: https://archlinuxarm.org/

To get up and running with an embedded board and Arch, it's advised to have an x86 host machine with Linux (any distribution will do) installed. This makes partitioning of the SD cards easier.

This guide has been tested with both a Beagleboard-Xm (TI) and a Wandboard (Freescale IMX). Both are ARMV7H architectures.

We're assuming that the embedded devices is running without a display and as such are only building **vscpd**.

### Step 1: Install ArchLinuxArm

The ArchLinuxArm website details the installation instructions for each supported target on their website. Examples for [Wandboard](https://archlinuxarm.org/platforms/armv7/freescale/wandboard) and [Beagleboard-Xm](https://archlinuxarm.org/platforms/armv7/ti/beagleboard-xm).

After installing, connect the board to your network (assuming DHCP). You can SSH to the board by using the default hostname "alarm" or alternatively, look up the IP address assigned by the DHCP server. The default user and password is also set to "alarm". Root password is "root".

If the connection fails, it's time to bring out a serial cable and see what's going wrong. Default serial port settings are 115200baud, 8bits, no parity. For Wandboard you'll need a null-modem serial cable.
    
### Step 2: Change hostname, user and password

Having default names for the host and users isn't the best way to have a secured system. So: [Change the hostname](https://wiki.archlinux.org/index.php/Network_configuration#Set_the_hostname),

[add a user](https://wiki.archlinux.org/index.php/users_and_groups#Example_adding_a_user) 

and [remove](https://wiki.archlinux.org/index.php/users_and_groups#Other_examples_of_user_management) the default 'alarm' user. Don't forget to change the root password!

Obviously, this is a good point to setup network settings, time & date (ntpd) etc etc. The [ArchLinux Wiki](https://wiki.archlinux.org/) is an excellent source of information and applicable to ArchLinuxArm since they're using the same packages.
    
### Step 3: Update and install required packages

    
One of the obvious differences to Debian based systems, is that Arch is using [pacman](https://wiki.archlinux.org/index.php/Pacman) (no, not the game) as a package manager. It takes some getting used to but is extremely user friendly. Rebuilding packages is a breeze as you'll see.

These commands need to be executed with root privileges, so:

```bash
    su
```    
    
and provide your root password.

To run a full system upgrade:

```bash
pacman -Syu
```

To install a package, simply enter:

```bash
pacman -S xxx
```

where xxx is the package name.

Following packages are required for this guide:

*  git
*  gcc
*  make
*  libpcap
*  fakeroot
*  screen  
    
Remember to exit root

```bash
exit
```
    
It's a good idea to reboot at this point.


###  Step 4: Get the VSCP sources

    
You can follow step 7 above or since we have GIT installed:

```bash
git clone https://github.com/grodansparadis/vscp.git
```

In a location you choose.

### Step 5: build VSCP

As root (su), do:

```bash
cd vscp_software
./configure --enable-ssl
```
    
Modify the makefile so that vscpd is not added to the init.d system, by commenting these two lines in the Makefile.

```bash 
#	$(INSTALL_PROGRAM) -b -m755 vscpd.startup_script_debian /etc/init.d/vscpd
#	update-rc.d vscpd defaults
```
    
Start the installation. Optionally, you can use **screen** again.

```bash
make install
```

### Step 6: install vscpd in systemd

Write the following, as root, to 

/etc/systemd/system/vscpd.service:

    [Unit]
    Description=Very Simple Control Protocol Daemon
    [Service] 
    Type=forking 
    PIDFile=/var/run/vscpd/vscpd.pid 
    ExecStart=-/usr/local/bin/mqtt-vscpd
    TimeoutStopSec=1
    RuntimeDirectory=vscpd
    [Install]
    WantedBy=multi-user.target

Refresh systemd by running

```bash
systemctl daemon-reload
```
    
You can now start and stop vscpd by doing

```bash
systemctl start vscpd
systemctl stop vscpd
```
    
The service will be automatically started upon power up when you do

```bash
systemctl enable vscpd
```
    

## Installing vscpd on Windows

The current version 15.0 is not (yet) available on Windows. You can however use Windows Subsystem for Linux (WSL) to run it if you like. Install instructions is [here](http://localhost:3000). With the system installed follow the Linux install instructions.


## MQTT

From this version MQTT is central and the vscp server **must have** a MQTT broker to function. Initial configurations files use the Mosquitto test server (test.mosquitto.org:1883) which is open and free to use for testing. There are other [free and open brokers](https://mntolia.com/10-free-public-private-mqtt-brokers-for-testing-prototyping/) available for test. In a full production environment you should almost always setup your own broker or subscribe to some of the brokers that are available (such as the ones in the lin above).

To test, debug and do work with the VSCP tcp/ip daemon server you also need a MQTT client. We use the [VSCP Works tool](https://github.com/grodansparadis/vscp-works-qt) for much of our work. This tool is currently being rewritten and MQTT support and other functionality is added as time goes.

For development we use the Mosquitto client tools. The main tools we use are [mosquitto_pub](https://mosquitto.org/man/mosquitto_pub-1.html) and [mosquitto_sub](https://mosquitto.org/man/mosquitto_sub-1.html). On a debian based system you can install them with

```bash
sudo apt install mosquitto-clients
```

Most samples in this documentation referee to these tools in some way.

Another MQTT tool that is useful to have installed is the [MQTT Explore](http://mqtt-explorer.com/).


[filename](./bottom_copyright.md ':include')
