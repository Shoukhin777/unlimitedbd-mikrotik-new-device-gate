# MikroTik New Device Gate

Hold every new device on a MikroTik network until you approve it, using the RouterOS 7 REST API.

**Created and owned by Shoukhin.** Python 3.10 or later, standard library only.

Someone joins your Wi-Fi with the password. This tool notices the new device, puts it on a blocked list on the router, and tells you. It stays blocked until you approve it.

## Set up

1. On the router, enable HTTPS (`www-ssl`) with a certificate, and create a user that can read and write but not manage users. Allow it from this computer only.
2. Copy `config.example.json` to `config.json` and edit it. `ca_file` is the certificate that signed the router's certificate.
3. Put the password in the environment: `MIKROTIK_PASSWORD`. It is never read from the configuration file.
4. Print the two firewall rules and paste them into the router once:

       python tool.py rules

5. Approve everything that is connected now:

       python tool.py baseline

6. Keep it running, for example as a systemd service:

       python tool.py watch --every 15

## Daily use

    python tool.py list
    python tool.py approve 02:00:00:00:00:0A
    python tool.py restrict 02:00:00:00:00:0A

`notify_command` in the configuration is optional. The tool runs it once for each new device, with a JSON object (`mac`, `name`, `address`) on standard input. No shell is used, because device names are chosen by strangers.

## Safety

- It refuses to run before `baseline`, because everything would be blocked.
- After each change it reads the list back, and reports an error if the router did not confirm it.
- Entries you add to the same list by hand are left alone.
- It refuses plain HTTP, except to this computer.

Keep a way into the router that does not depend on this tool.

## Limits

IPv4 only. A new device has network access until the next check. Phones with random MAC addresses count as new after each change. Devices on the same switch or Wi-Fi can still reach each other.

**What it touches:** Adds and removes entries in one address list on your router. It touches only entries that carry its own comment.

## Tests

    python -m unittest -v

The tests run on Linux and Windows with Python 3.10 and 3.13. They use made-up data and no outside service.

## License

MIT
