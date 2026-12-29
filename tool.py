"""Hold every new device on a MikroTik network until you approve it.

The router keeps one firewall address list of devices waiting for approval. This tool compares the
DHCP leases with your approved MAC addresses and keeps that list right, over the RouterOS 7 REST API.
It changes only address-list entries that carry its own comment. Created and owned by Shoukhin."""
import argparse, base64, contextlib, ipaddress, json, os, re, ssl, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
from pathlib import Path

TAG = "new-device-gate:"
MAC = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}\Z")
LIST = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,40}\Z")


class Router:
    def __init__(self, url, user, password, ca_file=None, timeout=10):
        parts = urllib.parse.urlsplit(url)
        local = parts.hostname in ("127.0.0.1", "localhost", "::1")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ValueError("router_url must start with https://")
        self.base = url.rstrip("/") + "/rest"
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.timeout = timeout
        handlers = [urllib.request.ProxyHandler({})]
        if parts.scheme == "https":
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
        self.open = urllib.request.build_opener(*handlers).open

    def call(self, method, path, body=None):
        request = urllib.request.Request(self.base + path, method=method,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with self.open(request, timeout=self.timeout) as r:
                data = r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"router refused {method} {path.split('?')[0]}: HTTP {e.code}") from None
        return json.loads(data) if data.strip() else None

    def leases(self, server=None):
        rows = self.call("GET", "/ip/dhcp-server/lease?status=bound")
        if not isinstance(rows, list):
            raise RuntimeError("the router sent no lease list")
        out = {}
        for r in rows:
            mac, address = str(r.get("active-mac-address", "")).upper(), str(r.get("active-address", ""))
            if server and r.get("server") != server:
                continue
            try:
                ipaddress.IPv4Address(address)
            except ValueError:
                continue
            if MAC.match(mac):
                name = "".join(c for c in str(r.get("host-name", "")) if c.isprintable())[:60]
                out[mac] = {"address": address, "name": name}
        return out

    def held(self, name):
        rows = self.call("GET", "/ip/firewall/address-list?" + urllib.parse.urlencode({"list": name}))
        return {r[".id"]: (r["address"].split("/")[0], r["comment"][len(TAG):]) for r in rows
                if r.get("list") == name and str(r.get("comment", "")).startswith(TAG)}

    def hold(self, name, address, mac):
        self.call("PUT", "/ip/firewall/address-list", {"list": name, "address": address, "comment": TAG + mac})

    def release(self, ident):
        self.call("DELETE", "/ip/firewall/address-list/" + urllib.parse.quote(ident, safe="*"))


def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def save(path, state):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".gate-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(name, path)


@contextlib.contextmanager
def locked(path, wait=60):
    """One change at a time, so that an approval made during a check is never overwritten."""
    lock, end = path.with_name(path.name + ".lock"), time.monotonic() + wait
    while True:
        try:
            os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            break
        except (FileExistsError, PermissionError):
            if time.monotonic() > end:
                raise RuntimeError(f"another command is still working; if not, delete {lock}") from None
            time.sleep(0.1)
    try:
        yield
    finally:
        lock.unlink()


def plan(leases, state, held):
    """Return (entries to add, entry ids to remove). A device is free only when it was approved."""
    want = {(v["address"], mac) for mac, v in leases.items() if state["devices"].get(mac, {}).get("choice") != "approved"}
    have = set(held.values())
    return sorted(want - have), sorted(i for i, pair in held.items() if pair not in want)


def cycle(router, config, state, now, notify=None):
    """One pass. Returns the MAC addresses seen for the first time."""
    if not any(d.get("choice") == "approved" for d in state["devices"].values()):
        raise RuntimeError("no approved devices: run 'baseline' first, or everything would be held")
    leases, new = router.leases(config.get("dhcp_server")), []
    for mac, lease in leases.items():
        device = state["devices"].get(mac)
        if device is None:
            device = state["devices"][mac] = {"choice": None, "first_seen": int(now), "notified": False}
            new.append(mac)
        device.update(address=lease["address"], last_seen=int(now))
        if lease["name"]:
            device["name"] = lease["name"]
    add, remove = plan(leases, state, router.held(config["address_list"]))
    for address, mac in add:
        router.hold(config["address_list"], address, mac)
    for ident in remove:
        router.release(ident)
    if set(router.held(config["address_list"]).values()) != {
            (v["address"], m) for m, v in leases.items() if state["devices"][m]["choice"] != "approved"}:
        raise RuntimeError("the router did not confirm the list")
    for mac, device in state["devices"].items():
        if notify and device["choice"] is None and not device["notified"] and mac in leases:
            device["notified"] = notify({"mac": mac, "name": device.get("name", ""), "address": device["address"]})
    return new


def notifier(command):
    if not command:
        return None

    def notify(device):
        try:
            done = subprocess.run(command, input=json.dumps(device), text=True, timeout=30, stdout=subprocess.DEVNULL)
            return done.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            print("notification failed:", type(e).__name__, file=sys.stderr)
            return False
    return notify


def rules(name):
    return "\n".join([
        "# Paste these into the router once. The first rule must stay above any fasttrack or accept rule.",
        f'/ip firewall filter add chain=forward src-address-list={name} action=drop comment="new-device-gate forward" place-before=0',
        f'/ip firewall filter add chain=forward dst-address-list={name} action=drop comment="new-device-gate return" place-before=0'])


def read_config(path):
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    if not LIST.match(config.get("address_list", "")):
        raise ValueError("address_list must be a short plain name")
    command = config.get("notify_command")
    if command is not None and (not isinstance(command, list) or not all(isinstance(x, str) for x in command)):
        raise ValueError("notify_command must be a list of strings")
    return config


def main(argv=None):
    p = argparse.ArgumentParser(description="Hold new devices on a MikroTik network until approved")
    p.add_argument("--config", default="config.json")
    p.add_argument("--state", type=Path, default=Path("state.json"))
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("rules", help="print the firewall rules to add once")
    sub.add_parser("baseline", help="approve every device that is connected now")
    sub.add_parser("list", help="show known devices")
    sub.add_parser("once", help="one check")
    watch = sub.add_parser("watch", help="check again and again")
    watch.add_argument("--every", type=int, default=15)
    for name in ("approve", "restrict"):
        sub.add_parser(name).add_argument("mac")
    a = p.parse_args(argv)
    try:
        config = read_config(a.config)
        if a.action == "rules":
            print(rules(config["address_list"]))
            return 0
        state = load(a.state)
        if a.action == "list":
            for mac, d in sorted((state or {"devices": {}})["devices"].items(), key=lambda x: (x[1]["choice"] is not None, x[0])):
                print(mac, d.get("address", "-"), d["choice"] or "WAITING", d.get("name", ""))
            return 0
        password = os.environ.get("MIKROTIK_PASSWORD")
        if password is None:
            raise ValueError("set MIKROTIK_PASSWORD in the environment")
        router = Router(config["router_url"], config["user"], password, config.get("ca_file"))
        if a.action == "baseline":
            if state is not None:
                raise ValueError("a state file already exists; nothing was changed")
            now, leases = int(time.time()), router.leases(config.get("dhcp_server"))
            if not leases:
                raise ValueError("no connected devices found")
            save(a.state, {"devices": {m: {"choice": "approved", "first_seen": now, "last_seen": now, "notified": True, **v}
                                       for m, v in leases.items()}})
            print(f"approved {len(leases)} connected devices")
            return 0
        if state is None:
            raise ValueError("run 'baseline' first")
        if a.action in ("approve", "restrict"):
            mac = a.mac.upper().replace("-", ":")
            if not MAC.match(mac):
                raise ValueError("not a MAC address")
            with locked(a.state):
                state = load(a.state)
                device = state["devices"].setdefault(mac, {"first_seen": int(time.time()), "notified": True})
                device["choice"] = "approved" if a.action == "approve" else "restricted"
                cycle(router, config, state, time.time())
                save(a.state, state)
            print(mac, device["choice"])
            return 0
        notify = notifier(config.get("notify_command"))
        while True:
            try:
                with locked(a.state):
                    state = load(a.state) or state  # approvals made by another command
                    for mac in cycle(router, config, state, time.time(), notify):
                        print("new device held:", mac, state["devices"][mac].get("name", ""), flush=True)
                    save(a.state, state)
            except (OSError, RuntimeError, ValueError, KeyError) as e:
                print("check failed:", e, file=sys.stderr, flush=True)
                if a.action == "once":
                    return 1
            if a.action == "once":
                return 0
            time.sleep(max(5, a.every))
    except (OSError, ValueError, KeyError, RuntimeError) as e:
        print("error:", e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
