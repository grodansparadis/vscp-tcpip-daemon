# faq

## 'service vscpd start' does not work
The service runs the daemon with `-s`, which writes no pid file: see `systemctl status vscpd` and `journalctl -u vscpd` for why it stopped. Started by hand without `-s`, the daemon writes its process id to */var/run/vscpd.pid*.

Use **pgrep vscpd** to see if the VSCP tcp/ip daemon is already running. If it is stop it with **service vscpd stop** or if that does not work **kill -kill 'pid'** where *pid* is the process number you get from pgrep.

## How do I remove the VSCP tcp/ip daemon startup script

Use

> sudo update-rc.d vscpd remove


[filename](./bottom_copyright.md ':include')
