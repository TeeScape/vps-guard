"""smoke_check / smoke_accept with a fake Chrome that draws known pages. Nothing touches a server.
Run: python3 tests/test_visualsmoke.py"""
import json, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "mcp"))
import visualsmoke as v  # noqa: E402

FAKE = r'''#!/usr/bin/env python3
import json, os, sys
sys.path.insert(0, %(mcp)r)
import visualsmoke as v
shot = [a for a in sys.argv if a.startswith("--screenshot=")][0].split("=", 1)[1]
url = sys.argv[-1]
pages = json.load(open(%(pages)r))
kind = pages.get(url, "a")
if kind == "fail":
    sys.stderr.write("net::ERR_NAME_NOT_RESOLVED\n"); sys.exit(1)
w, h = 200, 120
rows = []
for y in range(h):
    r = bytearray()
    for x in range(w):
        if kind == "blank":
            px = (240, 240, 240)
        elif kind == "b" and y < 60:
            px = (20, 20, 200)
        else:
            px = (255, 255, 255) if (x // 20 + y // 20) %% 2 else (0, 0, 0)
        r += bytes(px)
    rows.append(r)
v.write_png(shot, w, h, rows)
'''


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pages = os.path.join(self.tmp, "pages.json")
        self.chrome = os.path.join(self.tmp, "chrome")
        with open(self.chrome, "w") as f:
            f.write(FAKE % {"mcp": os.path.join(HERE, "..", "mcp"), "pages": self.pages})
        os.chmod(self.chrome, 0o755)
        self.cfg = {"dir": os.path.join(self.tmp, "smoke"), "chrome": self.chrome, "keep_runs": 2}
        self.states = {"a.com": "200", "www.a.com": "200", "b.com": "200", "c.com": "200", "skip.com": "200"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def set_pages(self, d):
        with open(self.pages, "w") as f:
            json.dump(d, f)

    def run_check(self, args=None, states=None):
        st = states or self.states
        return v.tool_smoke_check(lambda: st, args or {}, self.cfg, ["skip.com"])["structuredContent"]

    def by(self, sc):
        return {r["key"]: r for r in sc["results"]}

    def test_png_roundtrip_all_filters(self):
        import struct, zlib
        w, h = 7, 5
        rows = [bytes((x * 30 + y * 7 + c) & 255 for x in range(w) for c in range(4)) for y in range(h)]
        def enc(ft, line, prev):
            out = bytearray(line)
            for i in range(len(line)):
                a = line[i - 4] if i >= 4 else 0
                b = prev[i]
                c = prev[i - 4] if i >= 4 else 0
                if ft == 1: out[i] = (line[i] - a) & 255
                elif ft == 2: out[i] = (line[i] - b) & 255
                elif ft == 3: out[i] = (line[i] - ((a + b) >> 1)) & 255
                elif ft == 4:
                    p = a + b - c; pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                    out[i] = (line[i] - (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
            return bytes([ft]) + bytes(out)
        prev, raw = bytes(w * 4), b""
        for y, r in enumerate(rows):
            raw += enc(y % 5, r, prev); prev = r
        chunk = lambda t, b: struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)
        p = os.path.join(self.tmp, "x.png")
        with open(p, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
                    + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
        _, _, got = v.read_png(p)
        want = [bytes(b for i, b in enumerate(r) if i % 4 != 3) for r in rows]
        self.assertEqual(got, want)

    def test_first_run_new_then_same(self):
        self.set_pages({})
        sc = self.run_check()
        r = self.by(sc)
        self.assertEqual(set(r), {"a.com", "b.com", "c.com"})  # www.a.com folded, skip.com skipped
        self.assertTrue(all(x["state"] == "NEW" for x in r.values()))
        self.assertEqual(sorted(sc["accepted_as_baseline"]), ["a.com", "b.com", "c.com"])
        r = self.by(self.run_check())
        self.assertTrue(all(x["state"] == "SAME" and x["change"] == 0 for x in r.values()))

    def test_changed_blank_failed(self):
        self.set_pages({})
        self.run_check()
        self.set_pages({"https://b.com/": "b", "https://c.com/": "blank", "https://a.com/": "fail"})
        r = self.by(self.run_check())
        self.assertEqual(r["b.com"]["state"], "CHANGED")
        self.assertGreater(r["b.com"]["change"], 0.4)
        self.assertTrue(os.path.isfile(r["b.com"]["diff"]))
        v.read_png(r["b.com"]["diff"])
        self.assertEqual(r["c.com"]["state"], "BLANK")
        self.assertEqual(r["a.com"]["state"], "FAILED")
        self.assertIn("ERR_NAME_NOT_RESOLVED", r["a.com"]["error"])

    def test_code_change_flags_same_page(self):
        self.set_pages({})
        self.run_check()
        st = dict(self.states, **{"a.com": "502"})
        r = self.by(self.run_check(states=st))
        self.assertEqual(r["a.com"]["state"], "CHANGED")
        self.assertTrue(r["a.com"]["code_changed"])

    def test_blank_first_shot_not_baseline(self):
        self.set_pages({"https://c.com/": "blank"})
        sc = self.run_check()
        self.assertNotIn("c.com", sc["accepted_as_baseline"])
        self.set_pages({})
        self.assertEqual(self.by(self.run_check())["c.com"]["state"], "NEW")

    def test_accept_makes_change_the_baseline(self):
        self.set_pages({})
        self.run_check()
        self.set_pages({"https://b.com/": "b"})
        self.run_check()
        out = v.tool_smoke_accept({"sites": ["b.com"]}, self.cfg)["structuredContent"]
        self.assertEqual(out["accepted"], ["b.com"])
        r = self.by(self.run_check())
        self.assertEqual(r["b.com"]["state"], "SAME")
        with self.assertRaises(RuntimeError):
            v.tool_smoke_accept({"sites": []}, self.cfg)

    def test_sites_filter_and_extra_url(self):
        self.set_pages({})
        sc = self.run_check({"sites": ["b.com", "https://x.org/app/"]})
        self.assertEqual(sorted(self.by(sc)), ["b.com", v.key_for("https://x.org/app/")])

    def test_prune_keeps_runs(self):
        self.set_pages({})
        for _ in range(4):
            self.run_check({"sites": ["a.com"]})
        self.assertEqual(len(os.listdir(os.path.join(self.cfg["dir"], "runs"))), 2)

    def test_keys_do_not_collide(self):
        a, b = v.key_for("https://x.com/a/b"), v.key_for("https://x.com/a_b")
        self.assertNotEqual(a, b)
        self.assertEqual(v.key_for("https://A.com/"), "a.com")

    def test_corrupt_baseline_json_refuses(self):
        self.set_pages({})
        self.run_check()
        with open(os.path.join(self.cfg["dir"], "baseline", "baseline.json"), "w") as f:
            f.write("{broken")
        with self.assertRaises(RuntimeError):
            self.run_check()

    def test_truncated_png_is_failed_not_crash(self):
        self.set_pages({})
        self.run_check()
        with open(os.path.join(self.cfg["dir"], "baseline", "b.com.png"), "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x01")
        self.set_pages({"https://c.com/": "blank"})
        r = self.by(self.run_check())
        self.assertIn("unreadable", r["b.com"]["note"]); self.assertEqual(r["b.com"]["state"], "CHANGED")
        self.assertEqual(r["c.com"]["state"], "BLANK")
        self.assertEqual(r["a.com"]["state"], "SAME")

    def test_accept_skips_blank(self):
        self.set_pages({})
        self.run_check()
        self.set_pages({"https://c.com/": "blank"})
        self.run_check()
        out = v.tool_smoke_accept({"sites": ["all"]}, self.cfg)["structuredContent"]
        self.assertIn("c.com", out["skipped"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
