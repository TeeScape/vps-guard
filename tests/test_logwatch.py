"""log_errors / http_stats against fixture logs and a fake journal. Nothing touches a server.
Run: python3 tests/test_logwatch.py"""
import gzip, importlib.util, json, os, shutil, subprocess, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MCP = os.path.join(HERE, "..", "mcp")
sys.path.insert(0, MCP)
import logwatch  # noqa: E402

NOW = 1797256800  # 2026-12-14 15:00:00 UTC
os.environ["TZ"] = "UTC"
time.tzset()


def jline(ts, msg, unit="hifi.service", prio="6", pid="100", about=None):
    r = {"__REALTIME_TIMESTAMP": str(int(ts * 1e6)), "MESSAGE": msg, "PRIORITY": prio, "_PID": pid}
    if about:
        r["_SYSTEMD_UNIT"] = "init.scope"
        r["UNIT"] = about
    else:
        r["_SYSTEMD_UNIT"] = unit
    return json.dumps(r)


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ngx = os.path.join(self.tmp, "nginx")
        os.makedirs(self.ngx)
        t = NOW - 600
        journal = [
            jline(t, "Traceback (most recent call last):"),
            jline(t, '  File "/usr/lib/python3.12/site-packages/uvicorn/x.py", line 9, in run'),
            jline(t, '  File "/home/deploy/hifi/app/server.py", line 1441, in get_library'),
            jline(t, "    open(p)"),
            jline(t, "FileNotFoundError: [Errno 2] No such file or directory: '/data/a b [123].flac'"),
            jline(t + 5, "Traceback (most recent call last):"),
            jline(t + 5, '  File "/home/deploy/hifi/app/server.py", line 1441, in get_library'),
            jline(t + 5, "FileNotFoundError: [Errno 2] No such file or directory: '/data/other.flac'"),
            jline(t + 6, "ERROR:    Exception in ASGI application"),
            jline(t + 7, "INFO:     request with error=None finished"),          # not an error
            jline(t + 8, [27, 91, 51, 49, 109, 69, 82, 82, 79, 82, 27, 91, 48, 109, 32, 98, 111, 111, 109], unit="api.service"),
            jline(t + 9, "hifi.service: Failed with result 'timeout'.", about="hifi.service"),
            jline(t + 9, "hifi.service: Failed with result 'timeout'.", about="hifi.service"),
            jline(t + 9, "Accepted publickey for root", unit="ssh.service", prio="3"),  # noise unit
            jline(NOW - 7200, "ERROR old, outside the window"),
            jline(t + 20, "Traceback (most recent call last):", pid="7"),             # cut off at the edge
            jline(t + 21, "ERROR disk failure", unit="db.service", prio=["3", "6"]),   # repeated field
            jline(t + 22, "boom\nTraceback (most recent call last):\n  File \"/app/main.py\", line 3, in go\n"
                          "ValueError: broken", unit="one.service", pid="9"),          # whole traceback in one entry
            json.dumps({"__REALTIME_TIMESTAMP": str(int((t + 24) * 1e6)), "_TRANSPORT": "syslog", "PRIORITY": ["3", "\u00b2"],
                        "SYSLOG_IDENTIFIER": "backup", "MESSAGE": "ERROR backup failed"}),
            json.dumps({"__REALTIME_TIMESTAMP": str(int((t + 23) * 1e6)), "_TRANSPORT": "kernel", "PRIORITY": "3",
                        "MESSAGE": "Out of memory: Killed process 300 (python3) total-vm:1kB"}),
        ]
        jf = os.path.join(self.tmp, "journal.jsonl")
        with open(jf, "w") as f:
            f.write("\n".join(journal) + "\n")
        self.fakej = os.path.join(self.tmp, "journalctl")
        with open(self.fakej, "w") as f:
            f.write("#!/bin/sh\necho \"$@\" > %s/jargs\ncat %s\n" % (self.tmp, jf))
        os.chmod(self.fakej, 0o755)
        self.w("error.log", "\n".join([
            '2026/12/14 14:50:00 [error] 1#1: *5 connect() failed (111: Connection refused) while connecting to upstream, client: 1.2.3.4, server: hifi.x, request: "GET /api/library HTTP/2.0", upstream: "http://127.0.0.1:8370/api/library", host: "hifi.x"',
            '2026/12/14 14:51:00 [error] 1#1: *6 connect() failed (111: Connection refused) while connecting to upstream, client: 1.2.3.5, server: hifi.x, request: "GET /api/stream HTTP/2.0", upstream: "http://127.0.0.1:8370/api/stream", host: "hifi.x"',
            '2026/12/14 14:52:00 [error] 1#1: *7 open() "/var/www/a/favicon.ico" failed (2: No such file or directory), client: 1.1.1.1, server: a.com, request: "GET /favicon.ico HTTP/1.1", host: "a.com"',
            '2026/12/14 14:53:00 [error] 1#1: *8 access forbidden by rule, client: 9.9.9.9, server: a.com, request: "GET /.git/config HTTP/1.1", host: "a.com"',
            '2026/12/14 10:00:00 [error] 1#1: *1 connect() failed old line',
        ]) + "\n")
        acc = lambda ts, ip, path, st, rt="": '%s - - [%s] "GET %s HTTP/1.1" %d 10 "-" "ua"%s' % (
            ip, time.strftime("%d/%b/%Y:%H:%M:%S +0700", time.gmtime(ts + 7 * 3600)), path, st, (" " + rt) if rt else "")
        self.w("access.log", "\n".join([
            acc(NOW - 100, "1.2.3.4", "/api/library?x=1", 502),
            acc(NOW - 90, "1.2.3.4", "/api/library", 502),
            acc(NOW - 80, "1.2.3.4", "/api/items/123", 500),
            acc(NOW - 70, "5.5.5.5", "/.env", 404),
            acc(NOW - 60, "5.5.5.5", "/wp-login.php", 404),
            acc(NOW - 50, "1.2.3.4", "/old-page", 404),
            acc(NOW - 40, "1.2.3.4", "/", 200),
            acc(NOW - 9000, "1.2.3.4", "/outside", 500),
            acc(NOW - 30, "6.6.6.6", "X", 400).replace('"GET X HTTP/1.1"', '"-"'),   # no request line
            "garbage line",
        ]) + "\n")
        with gzip.open(os.path.join(self.ngx, "site.access.log.2.gz"), "wt") as f:
            f.write(acc(NOW - 200, "2.2.2.2", "/slow", 200, "3.500") + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def w(self, name, text):
        with open(os.path.join(self.ngx, name), "w") as f:
            f.write(text)

    def scan(self, **a):
        a.setdefault("since_min", 60)
        a.update(now=NOW, nginx_dir=self.ngx, journalctl=self.fakej)
        out = subprocess.run([sys.executable, os.path.join(MCP, "logscan.py"), json.dumps(a)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        return json.loads(out.stdout)

    def test_errors_grouped(self):
        r = self.scan(mode="errors")
        groups = {tuple(e["key"]): e for e in r["errors"][0]}
        fnf = [e for k, e in groups.items() if k[1] == "exception"]
        # two tracebacks with different file names collapse into one group, at the app's own frame
        self.assertEqual(fnf[0]["count"], 2)
        self.assertIn("FileNotFoundError: [Errno <n>] No such file or directory: '…'", fnf[0]["key"][2])
        self.assertEqual(fnf[0]["where"], "/home/deploy/hifi/app/server.py:1441 in get_library")
        keys = [k[:3] for k in groups]
        self.assertIn(("hifi.service", "log", "ERROR: Exception in ASGI application"), keys)
        self.assertIn(("api.service", "log", "ERROR boom"), keys)               # byte-array message, ANSI stripped
        self.assertFalse(any("request with error" in k[2] for k in groups))     # INFO line ignored
        self.assertFalse(any(k[0] == "ssh.service" for k in groups))            # noise unit
        self.assertFalse(any("old" in k[2] for k in groups))                    # outside window
        self.assertTrue(any("without a final exception" in k[2] for k in groups))
        up = [e for k, e in groups.items() if k[0] == "nginx hifi.x"]
        self.assertEqual(up[0]["count"], 2)                                     # grouped by upstream origin
        self.assertEqual(up[0]["key"][3], "http://127.0.0.1:8370")
        self.assertIn(("db.service", "log", "ERROR disk failure"), keys)
        one = [e for k, e in groups.items() if k[0] == "one.service"]
        self.assertEqual((one[0]["key"][2], one[0]["where"]), ("ValueError: broken", "/app/main.py:3 in go"))
        self.assertIn(["kernel", "OOM killed python3"], [e["key"] for e in r["lifecycle"][0]])
        self.assertIn(("backup", "log", "ERROR backup failed"), keys)
        life = r["lifecycle"][0]
        self.assertEqual((life[0]["key"], life[0]["count"]), (["hifi.service", "Failed with result 'timeout'"], 2))
        self.assertEqual(r["missing_files"][0][0]["key"], ["a.com"])
        self.assertTrue(any(k[0] == "nginx hifi.x" for k in groups))   # grouped by server block
        self.assertEqual(r["blocked"][0][0]["key"], ["a.com", "access forbidden by rule"])
        with open(os.path.join(self.tmp, "jargs")) as f:
            self.assertIn("--since @%d" % (NOW - 3600), f.read())

    def test_units_filter_passed_and_nginx_skipped(self):
        r = self.scan(mode="errors", units=["ssh.service"])
        self.assertIn("ssh.service", [e["key"][0] for e in r["errors"][0]])   # explicit unit not filtered as noise
        r = self.scan(mode="errors", units=["hifi.service"])
        with open(os.path.join(self.tmp, "jargs")) as f:
            self.assertIn("-u hifi.service", f.read())
        self.assertEqual(r["nginx_lines"], 0)

    def test_http(self):
        r = self.scan(mode="http")
        self.assertEqual(r["requests"], 9)   # 8 in access.log window (one without a request line) + 1 rotated gz
        s5 = {tuple(e["key"]): e["count"] for e in r["status_5xx"][0]}
        self.assertEqual(s5[("access.log", "GET", "/api/library")], 2)        # query string dropped
        self.assertEqual(s5[("access.log", "GET", "/api/items/:n")], 1)        # ids collapsed
        s4 = [tuple(e["key"]) for e in r["status_4xx"][0]]
        self.assertEqual(s4, [("access.log", "-", "-", 400), ("access.log", "GET", "/old-page", 404)])  # probes excluded
        self.assertEqual(r["probes"], 2)
        self.assertEqual(r["probe_ips"][0], ["5.5.5.5", 2])
        self.assertEqual(r["slow"][0][0]["key"], ["site.access.log", "GET", "/slow"])
        txt = logwatch.format_http(r, 60)
        self.assertIn("9 requests, 3 5xx", txt)
        self.assertEqual(r["files"]["access.log"]["4xx"], 4)

    def test_old_rotated_files_skipped(self):
        old = os.path.join(self.ngx, "access.log.9.gz")
        with gzip.open(old, "wt") as f:
            f.write("x\n")
        os.utime(old, (NOW - 86400 * 3, NOW - 86400 * 3))
        self.assertNotIn(old, [p for _, _, p in __import__("logscan").log_files(self.ngx, r"[\w.-]*access\.log", NOW - 3600)])

    def test_tool_through_fake_ssh(self):
        os.environ["PATH"] = os.path.join(HERE, "fakebin") + os.pathsep + os.environ["PATH"]
        calls = []

        def fake_ssh(script, timeout=0):
            calls.append(script)
            # rewrite the remote args so the scan reads the fixtures
            out = subprocess.run(["bash", "-s"], input=script.replace('"nginx_dir": "%s"' % self.ngx,
                                 '"nginx_dir": "%s", "journalctl": "%s", "now": %d' % (self.ngx, self.fakej, NOW)),
                                 stdout=subprocess.PIPE, text=True)
            return out.stdout
        r = logwatch.tool_log_errors(fake_ssh, {"since": "1h"}, self.ngx)
        t = r["content"][0]["text"]
        self.assertIn("Services crashing / restarting:", t)
        self.assertIn("hifi.service — Failed with result 'timeout'", t)
        self.assertIn("at /home/deploy/hifi/app/server.py:1441 in get_library", t)
        self.assertIn("Blocked by nginx rules", t)
        self.assertIn("<<'__VG_LOGSCAN_EOF__'", calls[0])

    def test_groups_are_bounded(self):
        import logscan
        g = logscan.Groups(cap=3)
        for i in range(10):
            g.add(("k%d" % i,), 1, "x")
        g.add(("k0",), 2, "x")
        rows, n, dropped = g.top(10)
        self.assertEqual((len(rows), dropped, rows[0]["count"]), (3, 7, 2))

    def test_validation(self):
        for bad in ("", "1y", "8d", "0m", "abc"):
            if bad:
                with self.assertRaises(ValueError):
                    logwatch.parse_since(bad)
        self.assertEqual(logwatch.parse_since("2h"), 120)
        self.assertEqual(logwatch.parse_since(None), 60)
        with self.assertRaises(ValueError):
            logwatch.tool_log_errors(lambda *a, **k: "", {"units": ["a; rm -rf /"]})
        with self.assertRaises(ValueError):
            logwatch.tool_http_stats(lambda *a, **k: "", {"top": 1000})
        with self.assertRaises(RuntimeError):
            logwatch.tool_http_stats(lambda *a, **k: "bash: python3: not found", {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
