# Solving problems and troubleshooting

The VSCP tcp/ip daemon has many parts and a lot of things can go wrong. In this section you can find some tips on how to solve some of the more common ones.

The VSCP wiki have a [faq](https://github.com/grodansparadis/vscp/wiki/FAQ) that also may be of help.

## The log file

The VSCP tcp/ip daemon writes errors and other  information to the log file. You can set how much information you want in the log file in the configuration file.

| Level | Description |
| ----- | ----------- |
| "trace" | Everything is logged |
| "debug" | Everything except trace is logged |
| "info" | info and above is logged |
| "err" | Errors and above is logged |
| "critical" | Only critical messages are logged |
| "off" | No logging |

You can also define a log that log on the console. This is only useful when the VSCP tcp/ip daemon is not run as a service.

The **debug** entry in the configuration file let you set flags to get different debug information from the VSCP tcp/ip daemon. 

The log file is by default located at 

```bash
sudo cat /var/log/log/vscp/vscpd.log
```

or with

```bash
sudo tail -f /var/log/log/vscp/vscpd.log
```

but there is also [lnav](http://lnav.org/) and other tools that can be used to view the system logs on your system. For a graphical viewer we can recommend [qjournalctl](https://github.com/pentix/qjournalctl).

```
lnav /var/log/vscp/vscpd.log
```

Do not set debug bits for information you are not interested in. There can be much information anyway without getting info from sources you have no problem or interest in.



## Driver log files
VSCP Level II drivers write debug information to a log file. The log file for a driver is typically located at __/var/log/vscp/vscp_drv_<driver_name>.log__.

## Config file

One common problem that will stop the VSCP tcp/ip daemon from running is to have a misconfigured configuration file. This file must be valid JSON and follow the rules. Check that it is valid JSON on the machine itself, so the password hashes in it do not leave it:

```bash
python3 -m json.tool /etc/vscp/vscpd.json > /dev/null && echo OK
```

or `jq . /etc/vscp/vscpd.json`. The command shows the line and column of an error.

## If you need help

If you need som help you can ask your questions and discuss things [here](https://github.com/grodansparadis/vscp/discussions). The VSCP repository is also the place to use for bug reports and similar. [Just open up a new issue for it](https://github.com/grodansparadis/vscp/issues). 

For drivers please use the relevant repository.

## Troubleshooting

The first step in any trouble shooting is of course to log as much as possible. Often you find the problem in the configuration file. 

Some checks that find most problems:

* **Does the daemon run?** `systemctl status vscpd` and `journalctl -u vscpd -e`. Run it in the foreground to see the startup messages: `sudo systemctl stop vscpd` and `sudo -u vscp /usr/sbin/vscpd -s -c /etc/vscp/vscpd.json -r /var/lib/vscp/vscpd`. Set `console-log-level` to `debug` in the `logging` section to see more.
* **Does it listen?** `ss -ltn | grep 9598`. A new installation listens on `127.0.0.1` only: connect from the same machine, or change `interface-address` in the `tcpip` section (see [the configuration](./configuring_the_vscp_daemon.md#config-tcpip)).
* **Can you log in?** `telnet localhost 9598`, then `user vscp` and `pass secret` (or your user). `-OK` after `pass` means a wrong user name or password, or that the user may not connect from your address (`allowed_remotes`).
* **Do events arrive?** Log in, give the `rcvloop` command, and watch events come in. If no events come from a driver, look in the log for errors when the driver was loaded (path, missing library, configuration file), and check the filter of your user.
* **Does a driver work?** Most drivers have a log of their own and a debug setting in their configuration file. See the documentation of the driver.

[filename](./bottom_copyright.md ':include')