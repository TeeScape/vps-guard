"""backup_status / backup_run / backup_verify against fake mysql/psql/dump tools and real SQLite files.
Nothing touches a server or a real database. Run: python3 tests/test_dbbackup.py"""
import gzip, io, json, os, shutil, sqlite3, stat, subprocess, sys, tarfile, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "mcp"))
import dbbackup  # noqa: E402

FAKE_MYSQL = r'''#!/usr/bin/env python3
import os, re, sys
st = os.environ["FAKE_DB"]; a = sys.argv[1:]
open(os.path.join(st, "log"), "a").write("mysql " + " ".join(a) + "\n")
d = os.path.join(st, "mysql")
if "-e" in a:
    q = a[a.index("-e") + 1]
    if "schemata" in q:
        print("shop\t30000\nshop_test\t500\nmysql\t1\nbig\t5000000000")
    elif q.startswith("CREATE DATABASE"):
        open(os.path.join(d, q.split("`")[1]), "w").close()
    elif q.startswith("DROP DATABASE"):
        n = q.split("`")[1]
        os.path.exists(os.path.join(d, n)) and os.unlink(os.path.join(d, n))
    elif "information_schema.tables" in q:
        n = re.search(r"table_schema='([^']+)'", q).group(1)
        t = open(os.path.join(d, n)).read().count("CREATE TABLE")
        print("%d\t%d" % (t, t * 5))
    sys.exit(0)
db = a[-1]
if not os.path.exists(os.path.join(d, db)):
    sys.exit("ERROR 1049: Unknown database")
data = sys.stdin.read()
open(os.path.join(d, db), "a").write(data)
open(os.path.join(st, "loaded"), "a").write(data)
'''
FAKE_DUMP = r'''#!/usr/bin/env python3
import sys
n = sys.argv[-1]
print("-- MariaDB dump 10.19  Distrib 10.11\n--\n-- Host: localhost    Database: %s\n" % n)
print("CREATE DATABASE /*!32312 IF NOT EXISTS*/ `%s`;\nUSE `%s`;" % (n, n))
print("CREATE TABLE `a` (id int);\nINSERT INTO `a` VALUES (1);\nCREATE TABLE `b` (id int);\n-- Dump completed on 2026-12-15")
'''
FAKE_PSQL = r'''#!/usr/bin/env python3
import os, sys
st = os.environ["FAKE_DB"]; a = sys.argv[1:]
open(os.path.join(st, "log"), "a").write("psql " + " ".join(a) + "\n")
d = os.path.join(st, "pg")
if "-c" in a:
    q = a[a.index("-c") + 1]
    if "pg_database" in q:
        print("app\t9000000\napp_test\t100")
    elif q.startswith("CREATE DATABASE"):
        open(os.path.join(d, q.split('"')[1]), "w").close()
    elif q.startswith("DROP DATABASE"):
        p = os.path.join(d, q.split('"')[1]); os.path.exists(p) and os.unlink(p)
    elif "pg_stat_user_tables" in q:
        print("3|42")
    sys.exit(0)
open(os.path.join(d, a[a.index("-d") + 1]), "a").write(sys.stdin.read())
'''
FAKE_PGDUMP = "#!/bin/sh\nprintf 'PGDMP\\001\\016fake custom dump of %s' \"$3\"\n"
FAKE_PGRESTORE = r'''#!/usr/bin/env python3
import os, sys
st = os.environ["FAKE_DB"]; a = sys.argv[1:]
data = sys.stdin.buffer.read()
open(os.path.join(st, "log"), "a").write("pg_restore " + " ".join(a) + "\n")
if not data.startswith(b"PGDMP"):
    sys.exit("pg_restore: error: input file does not appear to be a valid archive")
if "-f" in a:
    print("SET statement_timeout = 0;\nCREATE TABLE public.a (id int);\nCOPY public.a FROM stdin;\n1\n\\.\n"
          "-- PostgreSQL database dump complete")
elif "-l" in a:
    name = data.split(b"dump of ")[-1].decode() if b"dump of " in data else "app"
    print(";\n; Archive created at 2026-12-15\n;     dbname: %s\n;\n201; 1259 16390 TABLE public a app\n"
          "3400; 0 16390 TABLE DATA public a app" % name)
else:
    open(os.path.join(st, "pg", a[a.index("-d") + 1]), "a").write("restored")
'''


def write_exec(path, body):
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, 0o755)


def make_sqlite(path, rows=3):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    c = sqlite3.connect(path)
    c.execute("create table t (x)")
    c.executemany("insert into t values (?)", [(i,) for i in range(rows)])
    c.commit()
    c.close()


def local_ssh(script, timeout=60):
    p = subprocess.run(["bash", "-s"], input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=timeout)
    if p.returncode and not p.stdout.strip():
        raise RuntimeError(p.stderr)
    return p.stdout


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        j = lambda *a: os.path.join(self.tmp, *a)
        for d in ("bin", "state/mysql", "state/pg", "apps", "www", "bk", "dest", "scratch"):
            os.makedirs(j(d))
        os.environ["FAKE_DB"] = j("state")
        for n, body in (("mysql", FAKE_MYSQL), ("dump", FAKE_DUMP), ("psql", FAKE_PSQL),
                        ("pg_dump", FAKE_PGDUMP), ("pg_restore", FAKE_PGRESTORE)):
            write_exec(j("bin", n), body)
        with open(j("state/mysql/shop"), "w") as f:
            f.write("PRODUCTION")
        self.apps = j("apps")
        make_sqlite(j("apps/one/data/one.db"))
        make_sqlite(j("apps/two/data/two.db"))
        make_sqlite(j("apps/three/data/three.db"))
        make_sqlite(j("apps/one/backups/one-20261214.db"))          # backup of one.db by name
        os.makedirs(j("bk/shop"))
        with gzip.open(j("bk/shop/db_2026-12-14.sql.gz"), "wb") as f:
            f.write(subprocess.run([j("bin/dump"), "shop"], stdout=subprocess.PIPE).stdout)
        with open(j("bk/app.dump"), "wb") as f:
            f.write(b"PGDMP\x01\x0efake custom dump of app")
        with gzip.open(j("bk/gone.sql.gz"), "wb") as f:
            f.write(b"-- MySQL dump 10.13\n-- Host: localhost    Database: dropped_long_ago\n-- Dump completed\n")
        os.makedirs(j("apps/three/backups"))
        with tarfile.open(j("apps/three/backups/three-20261214.tar.gz"), "w:gz") as tf:
            tf.add(j("apps/three/data/three.db"), "data/three.db")
        self.p = {"apps_root": self.apps, "www_root": j("www"), "db_backups": j("dest")}
        self.extra = {"bins": {"mysql": [j("bin/mysql")], "mysqldump": [j("bin/dump")], "psql": [j("bin/psql")],
                               "pg_dump": [j("bin/pg_dump")], "pg_restore": [j("bin/pg_restore")]},
                      "db_roots": [self.apps, j("www")], "backup_roots": [j("bk"), self.apps], "tmp": j("scratch"), "reserve_pct": 0}
        if not shutil.which("zstd"):
            self.extra["bins"]["zstd"] = None

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def status(self, **a):
        return dbbackup.tool_backup_status(local_ssh, a, self.p, self.extra)

    def log(self):
        p = os.path.join(self.tmp, "state/log")
        return open(p).read() if os.path.exists(p) else ""

    def test_status_matches_backups_by_content(self):
        r = self.status()
        st = {(d["engine"], os.path.basename(d["name"])): d["status"] for d in r["structuredContent"]["dbs"]}
        self.assertEqual(st[("mariadb", "shop")], "OK")             # header says Database: shop
        self.assertEqual(st[("postgres", "app")], "OK")             # pg_restore -l says dbname: app
        self.assertEqual(st[("sqlite", "one.db")], "OK")
        self.assertEqual(st[("sqlite", "three.db")], "OK")          # inside a tar.gz
        self.assertEqual(st[("sqlite", "two.db")], "NONE")
        self.assertEqual(st[("mariadb", "shop_test")], "NONE")
        self.assertNotIn(("mariadb", "mysql"), st)
        self.assertNotIn(("sqlite", "one-20261214.db"), st)          # a backup is not a live database
        text = r["content"][0]["text"]
        self.assertIn("gone.sql.gz", text)                           # matches no live database
        self.assertIn("[test db]", text)
        # stale once the backups age past max_age_hours
        old = time.time() - 3 * 86400
        for d, _, fs in os.walk(self.tmp):
            for f in fs:
                os.utime(os.path.join(d, f), (old, old))
        st2 = {os.path.basename(d["name"]): d["status"] for d in self.status(max_age_hours=24)["structuredContent"]["dbs"]}
        self.assertEqual(st2["shop"], "STALE")

    def test_run_test_mode_writes_nothing_and_skips_test_and_big(self):
        r = dbbackup.tool_backup_run(local_ssh, {"targets": ["uncovered"]}, self.p, self.extra)
        names = {t["name"] for t in r["structuredContent"]["targets"]}
        self.assertEqual({os.path.basename(n) for n in names}, {"two.db"})
        self.assertIn("mariadb:big", r["content"][0]["text"])        # skipped by max_size_mb
        self.assertEqual(os.listdir(self.p["db_backups"]), [])
        self.assertNotIn("dump", self.log())

    def test_run_apply_dumps_checks_and_prunes(self):
        dest = self.p["db_backups"]
        os.makedirs(os.path.join(dest, "20200101-0000"))
        open(os.path.join(dest, "20200101-0000", ".vps-guard-run"), "w").close()
        os.makedirs(os.path.join(dest, "20200102-0000"))                 # old, but not ours: kept
        os.makedirs(os.path.join(dest, "keep-me"))
        two = os.path.join(self.apps, "two/data/two.db")
        r = dbbackup.tool_backup_run(local_ssh, {"targets": ["mariadb:shop", "postgres:app", "sqlite:" + two],
                                      "mode": "apply"}, self.p, self.extra)
        s = r["structuredContent"]
        res = {x["name"]: x for x in s["results"]}
        for n in ("shop", "app", two):
            self.assertNotIn("error", res[n], res[n])
            self.assertTrue(res[n]["check"]["ok"], res[n])
            self.assertEqual(stat.S_IMODE(os.stat(res[n]["path"]).st_mode), 0o600)
        self.assertEqual(res[two]["check"]["rows"], 3)
        self.assertEqual(res["shop"]["check"]["tables"], 2)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(res["shop"]["path"])).st_mode), 0o700)
        self.assertFalse(os.path.exists(os.path.join(dest, "20200101-0000")))
        self.assertTrue(os.path.exists(os.path.join(dest, "keep-me")))
        self.assertTrue(os.path.exists(os.path.join(dest, "20200102-0000")))
        self.assertEqual(open(os.path.join(self.tmp, "state/mysql/shop")).read(), "PRODUCTION")
        self.assertFalse([f for d, _, fs in os.walk(dest) for f in fs if f.endswith(".part")])
        # the fresh dumps now count as backups
        st = {os.path.basename(d["name"]): d["status"] for d in self.status()["structuredContent"]["dbs"]}
        self.assertEqual(st["two.db"], "OK")

    def test_verify_restore_stays_in_scratch_db(self):
        r = dbbackup.tool_backup_verify(local_ssh, {"paths": [os.path.join(self.tmp, "bk/shop/db_2026-12-14.sql.gz"),
                                                              os.path.join(self.tmp, "bk/app.dump")],
                                                    "restore": True}, self.p, self.extra)
        res = r["structuredContent"]["results"]
        self.assertTrue(all(x["ok"] and x["restore_ok"] for x in res), res)
        self.assertEqual(res[0]["restored_tables"], 2)
        self.assertEqual(open(os.path.join(self.tmp, "state/mysql/shop")).read(), "PRODUCTION")
        self.assertEqual(os.listdir(os.path.join(self.tmp, "state/mysql")), ["shop"])   # scratch dropped
        self.assertEqual(os.listdir(os.path.join(self.tmp, "state/pg")), [])
        log = self.log()
        self.assertIn("CREATE DATABASE `vg_verify_", log)
        self.assertIn("DROP DATABASE IF EXISTS `vg_verify_", log)
        loaded = open(os.path.join(self.tmp, "state/loaded")).read()
        self.assertIn("CREATE TABLE `a`", loaded)
        self.assertNotIn("USE `shop`", loaded)
        self.assertNotIn("CREATE DATABASE", loaded)
        self.assertIn("-u vg_verify_", log)                         # loaded as the scratch user

    def test_verify_refuses_multi_database_dump_and_cleans_up(self):
        p = os.path.join(self.tmp, "bk/all.sql")
        with open(p, "w") as f:
            f.write("-- MySQL dump 10.13\n-- Host: x    Database: \nUSE `shop`;\nCREATE TABLE `a` (id int);\n"
                    "USE `other`;\nCREATE TABLE `b` (id int);\n-- Dump completed\n")
        x = dbbackup.tool_backup_verify(local_ssh, {"paths": [p], "restore": True}, self.p, self.extra)
        x = x["structuredContent"]["results"][0]
        self.assertFalse(x["restore_ok"])
        self.assertIn("more than one database", x["restore_error"])
        self.assertEqual(os.listdir(os.path.join(self.tmp, "state/mysql")), ["shop"])
        self.assertEqual(open(os.path.join(self.tmp, "state/mysql/shop")).read(), "PRODUCTION")

    def test_verify_catches_cut_off_and_corrupt_files(self):
        cut = os.path.join(self.tmp, "bk/cut.sql.gz")
        with gzip.open(cut, "wb") as f:
            f.write(b"-- MariaDB dump 10.19\n-- Host: h    Database: shop\nCREATE TABLE `a` (id int);\nINSERT INTO")
        bad = os.path.join(self.tmp, "bk/bad.sql.gz")
        with open(bad, "wb") as f:
            f.write(gzip.compress(b"-- MariaDB dump\n-- Dump completed\n" * 50)[:60])
        junk = os.path.join(self.tmp, "bk/junk.db")
        with open(junk, "wb") as f:
            f.write(b"SQLite format 3\x00" + b"\xff" * 2000)
        r = dbbackup.tool_backup_verify(local_ssh, {"paths": [cut, bad, junk, "/nope/missing.sql"]}, self.p, self.extra)
        res = r["structuredContent"]["results"]
        self.assertFalse(any(x["ok"] for x in res), res)
        self.assertIn("cut off", res[0]["problem"])
        self.assertIn("0 of 4", r["content"][0]["text"])

    def test_cut_off_latest_backup_is_not_coverage(self):
        with gzip.open(os.path.join(self.tmp, "bk/shop/db_2026-12-15.sql.gz"), "wb") as f:
            f.write(b"-- MariaDB dump 10.19\n-- Host: h    Database: shop\nCREATE TABLE `a` (id int);\nINSERT")
        r = self.status()
        st = {d["name"]: d["status"] for d in r["structuredContent"]["dbs"]}
        self.assertEqual(st["shop"], "BROKEN")
        self.assertIn("cut off", r["content"][0]["text"])

    def test_restore_refuses_dump_that_reaches_outside(self):
        p = os.path.join(self.tmp, "bk/evil.sql")
        with open(p, "w") as f:
            f.write("-- MariaDB dump 10.19\n-- Host: h    Database: shop\n/*!40000 DROP DATABASE IF EXISTS `shop`*/;\n"
                    "CREATE TABLE `a` (id int);\n-- Dump completed\n")
        x = dbbackup.tool_backup_verify(local_ssh, {"paths": [p], "restore": True}, self.p, self.extra)
        x = x["structuredContent"]["results"][0]
        self.assertFalse(x["restore_ok"])
        self.assertIn("not restore-tested", x["restore_error"])
        self.assertNotIn("CREATE DATABASE", self.log())

    def test_refuses_when_disk_reserve_would_be_hit(self):
        self.extra["reserve_pct"] = 100
        r = dbbackup.tool_backup_run(local_ssh, {"targets": ["mariadb:shop"], "mode": "apply"}, self.p, self.extra)
        self.assertIn("Refused", r["content"][0]["text"])
        self.assertEqual(os.listdir(self.p["db_backups"]), [])

    def test_input_validation(self):
        for a in ({"targets": []}, {"targets": ["mariadb:x; drop"]}, {"targets": ["mariadb:nope"]},
                  {"targets": ["all"], "mode": "yes"}, {"targets": ["all"], "keep_days": 0}):
            with self.assertRaises(ValueError, msg=a):
                dbbackup.tool_backup_run(local_ssh, a, self.p, self.extra)
        with self.assertRaises(ValueError):
            dbbackup.tool_backup_verify(local_ssh, {"paths": ["relative.sql"]}, self.p, self.extra)


if __name__ == "__main__":
    unittest.main(verbosity=1)
