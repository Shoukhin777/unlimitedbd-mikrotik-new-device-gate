import base64, contextlib, io, json, os, sys, tempfile, threading, unittest, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
import tool

A, B, C = "02:00:00:00:00:0A", "02:00:00:00:00:0B", "02:00:00:00:00:0C"


class FakeRouter(BaseHTTPRequestHandler):
    """The three REST calls the tool uses, with RouterOS field names."""
    def log_message(self, *a): pass

    def send(self, code, body=None):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        s, url = self.server, urllib.parse.urlsplit(self.path)
        if self.headers["Authorization"] != "Basic " + base64.b64encode(b"gate:pw").decode():
            return self.send(401, {})
        q = dict(urllib.parse.parse_qsl(url.query))
        if url.path == "/rest/ip/dhcp-server/lease":
            return self.send(200, [x for x in s.leases if x["status"] == q["status"]])
        self.send(200, [x for x in s.entries if x["list"] == q["list"]])

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.n += 1
        entry = {".id": f"*{self.server.n:X}", **body}
        if not self.server.ignore_writes:
            self.server.entries.append(entry)
        self.send(201, entry)

    def do_DELETE(self):
        ident = self.path.rsplit("/", 1)[1]
        self.server.entries = [x for x in self.server.entries if x[".id"] != ident]
        self.send(204)


def lease(mac, address, name="", server="lan", status="bound"):
    return {"active-mac-address": mac, "active-address": address, "host-name": name, "server": server, "status": status}


class GateTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        s = self.router = ThreadingHTTPServer(("127.0.0.1", 0), FakeRouter)
        s.leases, s.entries, s.n, s.ignore_writes = [lease(A, "192.0.2.10", "laptop")], [], 0, False
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.told = self.dir / "told.txt"
        note = f"import sys;open({str(self.told)!r},'a').write(sys.stdin.read()+chr(10))"
        (self.dir / "c.json").write_text(json.dumps({"router_url": f"http://127.0.0.1:{s.server_port}", "user": "gate",
                                                     "dhcp_server": "lan", "address_list": "new-devices",
                                                     "notify_command": [sys.executable, "-c", note]}))
        self.env = {"MIKROTIK_PASSWORD": "pw"}

    def run_tool(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(["--config", str(self.dir / "c.json"), "--state", str(self.dir / "s.json"), *args])
        return code, out.getvalue() + err.getvalue()

    def held(self):
        return sorted((x["address"], x["comment"]) for x in self.router.entries)

    def test_new_device_is_held_then_approved(self):
        self.assertEqual(self.run_tool("baseline")[0], 0)
        self.router.leases.append(lease(B, "192.0.2.11", "unknown phone"))
        self.assertIn(B, self.run_tool("once")[1])
        self.assertEqual(self.held(), [("192.0.2.11", tool.TAG + B)])
        self.assertEqual(self.run_tool("approve", B.lower())[0], 0)
        self.assertEqual(self.held(), [])
        self.assertEqual(self.run_tool("restrict", B)[0], 0)
        self.assertEqual(self.held(), [("192.0.2.11", tool.TAG + B)])

    def test_owner_is_told_once(self):
        self.run_tool("baseline")
        self.router.leases.append(lease(B, "192.0.2.11", "phone"))
        self.run_tool("once")
        self.run_tool("once")
        lines = self.told.read_text().split("\n")[:-1]
        self.assertEqual([json.loads(x)["mac"] for x in lines], [B])

    def test_address_change_moves_the_hold(self):
        self.run_tool("baseline")
        self.router.leases.append(lease(B, "192.0.2.11"))
        self.run_tool("once")
        self.router.leases[-1] = lease(B, "192.0.2.77")
        self.run_tool("once")
        self.assertEqual(self.held(), [("192.0.2.77", tool.TAG + B)])

    def test_address_reused_by_an_approved_device_is_released(self):
        self.run_tool("baseline")
        self.router.leases.append(lease(B, "192.0.2.11"))
        self.run_tool("once")
        self.router.leases = [lease(A, "192.0.2.11")]
        self.run_tool("once")
        self.assertEqual(self.held(), [])

    def test_entries_made_by_people_are_never_touched(self):
        mine = {".id": "*F0", "list": "new-devices", "address": "192.0.2.200", "comment": "added by hand"}
        self.router.entries.append(mine)
        self.run_tool("baseline")
        self.run_tool("once")
        self.assertEqual(self.router.entries, [mine])

    def test_other_dhcp_servers_and_waiting_leases_are_ignored(self):
        self.run_tool("baseline")
        self.router.leases += [lease(B, "198.51.100.5", server="guest"), lease(C, "192.0.2.12", status="waiting")]
        self.assertEqual(self.run_tool("once"), (0, ""))
        self.assertEqual(self.held(), [])

    def test_refuses_without_baseline_and_never_overwrites_it(self):
        self.assertEqual(self.run_tool("once")[0], 2)
        self.run_tool("baseline")
        before = (self.dir / "s.json").read_text()
        self.assertEqual(self.run_tool("baseline")[0], 2)
        self.assertEqual((self.dir / "s.json").read_text(), before)

    def test_unconfirmed_change_is_an_error(self):
        self.run_tool("baseline")
        self.router.leases.append(lease(B, "192.0.2.11"))
        self.router.ignore_writes = True
        code, text = self.run_tool("once")
        self.assertEqual(code, 1)
        self.assertIn("did not confirm", text)

    def test_wrong_password_changes_nothing(self):
        self.run_tool("baseline")
        self.env = {"MIKROTIK_PASSWORD": "wrong"}
        code, text = self.run_tool("once")
        self.assertEqual(code, 1)
        self.assertIn("401", text)
        self.assertNotIn("wrong", text)

    def test_approval_during_a_check_is_kept(self):
        self.run_tool("baseline")
        self.router.leases.append(lease(B, "192.0.2.11"))
        self.run_tool("once")
        lock = self.dir / "s.json.lock"
        lock.touch()  # a check is running
        result = []
        t = threading.Thread(target=lambda: result.append(self.run_tool("approve", B)))
        t.start()
        t.join(0.5)
        self.assertEqual((result, len(self.held())), ([], 1))
        lock.unlink()
        t.join(20)
        self.assertEqual((result[0][0], self.held(), lock.exists()), (0, [], False))

    def test_plain_http_is_refused_except_on_this_computer(self):
        with self.assertRaises(ValueError):
            tool.Router("http://192.0.2.1", "u", "p")

    def test_rules_and_list(self):
        self.assertIn("src-address-list=new-devices action=drop", self.run_tool("rules")[1])
        self.run_tool("baseline")
        self.assertIn("approved laptop", self.run_tool("list")[1])


if __name__ == "__main__":
    unittest.main()
