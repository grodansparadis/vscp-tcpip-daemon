% VSCP-MKPASSWD(1) VSCP Daemon
% Åke Hedman, the VSCP project
% December 17, 2026

# NAME

vscp-mkpasswd - make password hashes for VSCP daemon users

# SYNOPSIS

**vscp-mkpasswd** [*options*] [*password*]

**vscp-mkpasswd** **\--verify** *hash* [*password*]

# DESCRIPTION

**vscp-mkpasswd** makes an Argon2id hash of a password for the **password** field of a **remoteuser** account in the VSCP daemon configuration file, */etc/vscp/vscpd.json*. The daemon never stores passwords, only these hashes.

Without a *password* argument the password is asked for twice and is not shown while it is typed. A password given as an argument can be seen by other users in the process list and is saved in the shell history; prefer the prompt or **\--stdin**.

When standard input is not a terminal, the password is read from its first line.

The hash uses the same Argon2id settings as the daemon (64 MiB of memory, about 0.1 s on a desktop computer), so checking a login does not need more memory than the daemon itself uses.

# OPTIONS

-s, \--stdin
: Read the password from the first line of standard input.

-c, \--verify *hash*
: Check a password against *hash* instead of making a new hash. Prints "Password matches" or "Password does not match".

-h, \--help
: Show a short help text.

-V, \--version
: Show the version.

# EXIT STATUS

0
: The hash was made, or the password matches (**\--verify**).

1
: An error, for example the two passwords typed were not the same or the password is empty.

2
: Wrong options.

3
: The password does not match (**\--verify**).

# EXAMPLES

Make a hash, typing the password at the prompt:

    $ vscp-mkpasswd
    Password:
    Password again:
    $argon2id$v=19$m=65536,t=2,p=1$...

Put the whole output line in the user's **password** field in */etc/vscp/vscpd.json*:

    "remoteuser": [
      {
        "username": "vscp",
        "password": "$argon2id$v=19$m=65536,t=2,p=1$...",
        "privilege": "admin",
        "allowed_remotes": "-0.0.0.0/0,+127.0.0.1"
      }
    ]

and restart the daemon with **systemctl restart vscpd**.

Make a hash in a script:

    printf '%s\n' "$NEW_PASSWORD" | vscp-mkpasswd --stdin

Check which password a hash belongs to:

    vscp-mkpasswd --verify '$argon2id$v=19$m=65536,t=2,p=1$...'

# FILES

*/etc/vscp/vscpd.json*
: The VSCP daemon configuration, with the **remoteuser** accounts.

# SEE ALSO

**vscpd**(8)

The VSCP daemon manual, section "Security and TLS": https://grodansparadis.github.io/vscp-tcpip-daemon/
