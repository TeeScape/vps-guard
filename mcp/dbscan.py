"""Runs ON the server (python3 - ARGS <<EOF): database inventory, backups, verification.
Stdlib only, python3.8+. Prints one JSON line at the end. Modes: status, run, verify.
Never writes to a production database: run only reads them; verify restore uses a scratch
database named vg_verify_<random> that it always drops."""
import gzip, hashlib, json, os, re, secrets, shutil, sqlite3, subprocess, sys, tarfile, tempfile, time

A = json.loads(sys.argv[1])
NOW = time.time()
NOTES = []
B = A.get("bins") or {}
SQLITE_MAGIC = b"SQLite format 3\x00"
SKIP_DIRS = {"node_modules", ".venv", "venv", ".git", ".cache", "site-packages", "__pycache__", ".npm", ".local",
             "dist-packages", "snap", "proc", "sys"}
SYS_MYSQL = {"information_schema", "performance_schema", "mysql", "sys"}
BACKUP_HINT = re.compile(r"backup|predeploy|snapshot|\bbak\b|dump", re.I)
DUMP_EXT = re.compile(r"\.(sql|dump|pgdump|db|sqlite3?|backup)(\.(gz|zst))?$", re.I)
TAR_EXT = re.compile(r"\.(tar\.gz|tgz|tar)$", re.I)
TAR_MAX = 300 << 20
STAMP_DIR = re.compile(r"^\d{8}-\d{4}(-\d+)?$")
MARKER = ".vps-guard-run"
TEST_RE = re.compile(r"(^|[_./-])test", re.I)
NAME_RE = re.compile(r"^[A-Za-z0-9_.$-]{1,64}$")


def b(name, default):
    return list(B.get(name) or default)


MYSQL = lambda: b("mysql", ["mysql"])
MYSQLDUMP = lambda: b("mysqldump", ["mariadb-dump"] if shutil.which("mariadb-dump") else ["mysqldump"])
PG = ["runuser", "-u", "postgres", "--"] if os.geteuid() == 0 else []
PSQL = lambda: b("psql", PG + ["psql", "-X"])
PGDUMP = lambda: b("pg_dump", PG + ["pg_dump"])
PGRESTORE = lambda: b("pg_restore", PG + ["pg_restore"])
ZSTD = lambda: (None if "zstd" in B and not B["zstd"] else
                b("zstd", ["zstd"]) if (B.get("zstd") or shutil.which("zstd")) else None)


def sh(argv, inp=None, timeout=120, stdin_file=None, env=None):
    if stdin_file:  # pg tools run as postgres, which cannot read root's 0600 backups: hand them the file
        with open(stdin_file, "rb") as f:
            p = subprocess.run(argv, stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                               env=env, start_new_session=True)
    else:
        p = subprocess.run(argv, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                           env=env, start_new_session=True)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace").strip()[-300:]


# ---------------------------------------------------------------- inventory

def mysql_dbs():
    try:
        rc, out, err = sh(MYSQL() + ["-N", "-B", "-e",
                          "select s.schema_name, coalesce(sum(t.data_length+t.index_length),0) from "
                          "information_schema.schemata s left join information_schema.tables t "
                          "on t.table_schema=s.schema_name group by 1"])
    except (OSError, subprocess.TimeoutExpired) as e:
        NOTES.append("mariadb: %s" % e)
        return []
    if rc:
        NOTES.append("mariadb: %s" % err)
        return []
    r = []
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) == 2 and p[0] not in SYS_MYSQL:
            r.append({"engine": "mariadb", "name": p[0], "size": int(float(p[1] or 0)), "test": bool(TEST_RE.search(p[0]))})
    return r


def pg_dbs():
    try:
        rc, out, err = sh(PSQL() + ["-At", "-F", "\t", "-c",
                          "select datname, pg_database_size(datname) from pg_database "
                          "where not datistemplate and datallowconn and datname <> 'postgres'"])
    except (OSError, subprocess.TimeoutExpired) as e:
        NOTES.append("postgres: %s" % e)
        return []
    if rc:
        NOTES.append("postgres: %s" % err)
        return []
    return [{"engine": "postgres", "name": p[0], "size": int(p[1]), "test": bool(TEST_RE.search(p[0]))}
            for p in (ln.split("\t") for ln in out.splitlines()) if len(p) == 2]


def is_sqlite(p):
    try:
        with open(p, "rb") as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def walk(roots, max_files=200000):
    seen, n = set(), 0
    for root in roots:
        if not os.path.isdir(root):
            continue
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not os.path.islink(os.path.join(d, x))]
            for f in files:
                p = os.path.join(d, f)
                if p in seen:
                    continue
                seen.add(p)
                n += 1
                if n > max_files:
                    NOTES.append("stopped walking after %d files" % max_files)
                    return
                yield p


def in_backup_dir(p, roots):
    rel = p
    for r in roots:
        if p.startswith(r.rstrip("/") + "/"):
            rel = p[len(r.rstrip("/")) + 1:]
            break
    return bool(BACKUP_HINT.search(os.path.dirname(rel))) or bool(BACKUP_HINT.search(os.path.basename(p)))


def sqlite_dbs(roots, backup_roots):
    out = []
    for p in walk(roots):
        if not p.endswith((".db", ".sqlite", ".sqlite3")) or in_backup_dir(p, roots + backup_roots):
            continue
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_size and is_sqlite(p):
            out.append({"engine": "sqlite", "name": p, "size": st.st_size, "mtime": st.st_mtime,
                        "test": bool(TEST_RE.search(os.path.basename(p)))})
    return out


# ---------------------------------------------------------------- reading dumps

def head_bytes(p, n=8192):
    try:
        if p.endswith(".gz"):
            with gzip.open(p, "rb") as f:
                return f.read(n)
        if p.endswith(".zst"):
            z = ZSTD()
            if not z:
                return b""
            pr = subprocess.Popen(z + ["-dc", "-q", p], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            data = pr.stdout.read(n)
            pr.kill()
            pr.wait()
            return data
        with open(p, "rb") as f:
            return f.read(n)
    except (OSError, EOFError, ValueError):
        return b""


def identify(p):
    """(engine, db name or None, format) of a backup file, from its content."""
    h = head_bytes(p)
    if h.startswith(SQLITE_MAGIC):
        return "sqlite", None, "sqlite"
    if h.startswith(b"PGDMP"):
        name = None
        try:
            rc, out, _ = sh(PGRESTORE() + ["-l"], timeout=60, stdin_file=p) if not p.endswith((".gz", ".zst")) else (1, "", "")
            m = re.search(r"^;\s+dbname:\s*(\S+)", out, re.M)
            name = m.group(1) if m else None
        except (OSError, subprocess.TimeoutExpired):
            pass
        return "postgres", name, "pg_custom"
    t = h.decode("utf-8", "replace")
    if "MySQL dump" in t or "MariaDB dump" in t or "mysqldump" in t.lower():
        m = re.search(r"Database:\s*([^\s`]+)", t) or re.search(r"^USE `([^`]+)`", t, re.M) \
            or re.search(r"Current Database: `([^`]+)`", t)
        return "mariadb", m.group(1) if m else None, "mysql_sql"
    if "PostgreSQL database dump" in t:
        m = re.search(r"^\\connect\s+\"?([^\s\"]+)", t, re.M)
        return "postgres", m.group(1) if m else None, "pg_sql"
    return None, None, None


def find_backups(roots, days):
    cut = NOW - days * 86400
    out = []
    for p in walk(roots):
        is_tar = bool(TAR_EXT.search(p))
        if not DUMP_EXT.search(p) and not is_tar:
            continue
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mtime < cut or not st.st_size:
            continue
        if is_tar:  # app backups that bundle the SQLite file with uploads
            if st.st_size > TAR_MAX or not in_backup_dir(p, roots):
                continue
            try:
                with tarfile.open(p) as tf:
                    members = []
                    for m in tf.getmembers():
                        if m.isfile() and m.size > 100 and m.name.endswith((".db", ".sqlite", ".sqlite3")):
                            f = tf.extractfile(m)
                            if f and f.read(16) == SQLITE_MAGIC:
                                members.append(m.name)
            except (tarfile.TarError, OSError, EOFError):
                continue
            if members:
                out.append({"path": p, "engine": "sqlite", "db": None, "format": "tar", "members": members,
                            "size": st.st_size, "mtime": st.st_mtime})
            continue
        eng, name, fmt = identify(p)
        if eng is None:
            continue
        if eng == "sqlite" and not in_backup_dir(p, roots) and not p.startswith(A["dest"].rstrip("/") + "/"):
            continue
        out.append({"path": p, "engine": eng, "db": name, "format": fmt, "size": st.st_size, "mtime": st.st_mtime})
    return out


def tokens(s):
    return set(t for t in re.split(r"[^a-z0-9]+", s.lower()) if t)


def match(dbs, backups, apps_root):
    """Attach each backup to the database it holds. Content first (dump header), file name second."""
    by_key = {(d["engine"], d["name"]): d for d in dbs}
    stems = {}
    for d in dbs:
        if d["engine"] == "sqlite":
            stems.setdefault(os.path.splitext(os.path.basename(d["name"]))[0].lower(), []).append(d)
    unmatched = []
    for bk in backups:
        hit = None
        if bk.get("format") == "tar":
            hits = []
            for m in bk["members"]:
                stem = re.sub(r"\.(db|sqlite3?)$", "", os.path.basename(m).lower())
                hits += [d for d in stems.get(stem, []) if len(stems[stem]) == 1 or
                         (app_of(d["name"], apps_root) or "\0") in bk["path"]]
            for d in hits:
                d.setdefault("backups", []).append(bk)
            if not hits:
                unmatched.append(bk)
            continue
        own = [d for d in dbs if d["engine"] == "sqlite" and bk["engine"] == "sqlite" and
               re.sub(r"\.zst$", "", os.path.basename(bk["path"])) == own_name(d["name"])]
        if own:  # written by backup_run: the file name is the source path
            own[0].setdefault("backups", []).append(bk)
            continue
        if bk["engine"] == "sqlite":
            stem = re.sub(r"(\.(db|sqlite3?|gz|zst))+$", "", os.path.basename(bk["path"]).lower())
            cands = [d for s, ds in stems.items() for d in ds if stem == s or stem.startswith(s + "-")
                     or stem.startswith(s + ".") or stem.startswith(s + "_")]
            if len(cands) > 1:
                bt = tokens(bk["path"])
                cands = [d for d in cands if app_of(d["name"], apps_root) and tokens(app_of(d["name"], apps_root)) <= bt] or \
                    [d for d in cands if os.path.dirname(os.path.dirname(d["name"])) in bk["path"]]
            hit = cands[0] if len(cands) == 1 else None
        elif bk["db"]:
            hit = by_key.get((bk["engine"], bk["db"]))
        else:
            bt = tokens(bk["path"])
            c = [d for d in dbs if d["engine"] == bk["engine"] and d["name"].lower() in bt]
            hit = c[0] if len(c) == 1 else None
            if hit:
                bk["by_name"] = True
        if hit:
            hit.setdefault("backups", []).append(bk)
        else:
            unmatched.append(bk)
    for d in dbs:
        bs = sorted(d.pop("backups", []), key=lambda x: -x["mtime"])
        d["backup_count"] = len(bs)
        d["latest"] = bs[0] if bs else None
    return unmatched


def app_of(p, apps_root):
    r = apps_root.rstrip("/") + "/"
    return p[len(r):].split("/", 1)[0] if p.startswith(r) else None


def disk(p):
    while p and not os.path.exists(p):
        p = os.path.dirname(p)
    u = shutil.disk_usage(p or "/")
    return {"path": p, "total": u.total, "free": u.free}


# ---------------------------------------------------------------- status

def mode_status():
    roots = A["db_roots"]
    broots = A["backup_roots"]
    dbs = mysql_dbs() + pg_dbs() + sqlite_dbs(roots, broots)
    backups = find_backups(sorted(set(broots + roots + [A["dest"]])), A.get("window_days", 8))
    unmatched = match(dbs, backups, A["apps_root"])
    for d in dbs:  # a fresh but cut-off dump is not coverage: check the newest one per database
        lt = d.get("latest")
        if lt and lt.get("format") in ("mysql_sql", "pg_sql", "pg_custom", "sqlite") and lt["size"] <= 2 << 30:
            try:
                c = check(lt["path"])
            except Exception as e:
                c = {"ok": False, "problem": str(e)[:200]}
            lt["complete"] = c.get("ok") if c.get("ok") is None else bool(c.get("ok"))  # None = could not check
            if not c.get("ok"):
                lt["problem"] = c.get("problem")
    return {"dbs": dbs, "unmatched": unmatched, "disk": disk(A["dest"]), "now": NOW}


# ---------------------------------------------------------------- processes

def kill_all(procs):
    """Kill each process and its whole group (runuser forks pg_dump as a child)."""
    for p in procs:
        if p and p.poll() is None:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                p.kill()
    for p in procs:
        if p:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass


def errfile():
    return tempfile.TemporaryFile(dir=A.get("tmp"))


def errtext(f):
    f.seek(0)
    return f.read().decode("utf-8", "replace").strip()[-300:]


class Deadline:
    """Kills the given processes when the time is up, so no read/write/wait can block forever."""
    def __init__(self, seconds, procs):
        import threading
        self.hit = False
        self.t = threading.Timer(seconds, self._fire, [procs])
        self.t.daemon = True
        self.t.start()

    def _fire(self, procs):
        self.hit = True
        kill_all(procs)

    def cancel(self):
        self.t.cancel()


# ---------------------------------------------------------------- run

def pipe_to(argv, out_path, compress, timeout):
    """argv | [zstd] > out_path.part, then rename. Fails if any stage fails; never leaves the .part."""
    part = out_path + ".part"
    procs, dl = [], None
    ok = False
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f, errfile() as e1, errfile() as e2:
            p1 = subprocess.Popen(argv, stdout=subprocess.PIPE if compress else f, stderr=e1, start_new_session=True)
            procs.append(p1)
            if compress:
                p2 = subprocess.Popen(compress + ["-q", "-3", "-T2", "-c"], stdin=p1.stdout, stdout=f, stderr=e2, start_new_session=True)
                procs.append(p2)
                p1.stdout.close()
            dl = Deadline(timeout, procs)
            rcs = [p.wait() for p in procs]
            dl.cancel()
            if dl.hit:
                raise RuntimeError("timed out after %ss" % timeout)
            if any(rcs):
                raise RuntimeError(errtext(e1) or errtext(e2) or "exit %s" % rcs)
        os.rename(part, out_path)
        ok = True
    finally:
        if dl:
            dl.cancel()
        kill_all(procs)
        if not ok and os.path.exists(part):
            os.unlink(part)


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s.strip("/"))[-100:]


def own_name(path):
    """File name backup_run gives a SQLite copy: readable tail + hash of the full path (no collisions)."""
    return "sqlite-%s-%s.db" % (safe_name(path), hashlib.sha1(path.encode("utf-8", "surrogateescape")).hexdigest()[:10])


def new_run_dir(dest):
    if not os.path.isdir(dest):
        os.makedirs(dest, mode=0o700, exist_ok=True)  # an existing folder keeps its permissions; run folders are 0700
    stamp = time.strftime("%Y%m%d-%H%M", time.localtime(NOW))
    for i in range(100):
        d = os.path.join(dest, stamp if i == 0 else "%s-%d" % (stamp, i))
        try:
            os.mkdir(d, 0o700)  # exclusive: two runs in the same minute get different folders
        except FileExistsError:
            continue
        with open(os.path.join(d, MARKER), "w") as f:
            f.write(json.dumps({"created": NOW, "pid": os.getpid()}))
        return d
    raise RuntimeError("could not create a run folder in %s" % dest)


def mode_run():
    dest = A["dest"]
    targets = A["targets"]
    z = ZSTD()
    dk = disk(dest)
    need = sum(t["size"] for t in targets)
    reserve = max(int(dk["total"] * A.get("reserve_pct", 5) / 100), 2 << 30)
    plan = {"dir": os.path.join(dest, time.strftime("%Y%m%d-%H%M", time.localtime(NOW))), "targets": targets,
            "estimate": need, "disk": dk, "reserve": reserve, "compress": bool(z)}
    if dk["free"] - need < reserve:
        plan["refused"] = "not enough free disk: %d free, need ~%d plus %d reserve" % (dk["free"], need, reserve)
        return plan
    if not A.get("apply"):
        plan["pruned"] = prune(dest, A["keep_days"], dry=True)
        return plan
    run_dir = plan["dir"] = new_run_dir(dest)
    results = []
    for t in targets:
        eng, name = t["engine"], t["name"]
        r = {"engine": eng, "name": name}
        t0 = time.time()
        try:
            if disk(dest)["free"] - t["size"] < reserve:
                raise RuntimeError("skipped: disk reserve reached")
            if eng == "mariadb":
                if not NAME_RE.match(name):
                    raise RuntimeError("bad database name")
                out = os.path.join(run_dir, "mariadb-%s.sql" % safe_name(name) + (".zst" if z else ""))
                pipe_to(MYSQLDUMP() + ["--single-transaction", "--quick", "--routines", "--events", "--triggers",
                                       "--hex-blob", "--databases", name], out, z, A.get("timeout", 1800))
            elif eng == "postgres":
                if not NAME_RE.match(name):
                    raise RuntimeError("bad database name")
                out = os.path.join(run_dir, "postgres-%s.dump" % safe_name(name))
                pipe_to(PGDUMP() + ["-Fc", "-d", name], out, None, A.get("timeout", 1800))
            elif eng == "sqlite":
                out = backup_sqlite(name, os.path.join(run_dir, own_name(name)), z)
            else:
                raise RuntimeError("unknown engine")
            r.update(path=out, size=os.path.getsize(out), check=check(out))
        except Exception as e:  # report and carry on with the next database
            r["error"] = str(e)[:300]
        r["seconds"] = round(time.time() - t0, 1)
        results.append(r)
    plan["results"] = results
    plan["pruned"] = prune(dest, A["keep_days"], dry=False, keep=run_dir)
    return plan


def backup_sqlite(name, raw, z):
    if not os.path.isfile(name) or not is_sqlite(name):
        raise RuntimeError("not a SQLite file")
    part = raw + ".part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    try:
        src = sqlite3.connect("file:%s?mode=ro" % name, uri=True, timeout=30)
        dst = sqlite3.connect(part)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        if not z:
            os.rename(part, raw)
            return raw
        out = raw + ".zst"
        rc, _, err = sh(z + ["-q", "-3", "-f", "-o", out + ".part", part], timeout=A.get("timeout", 1800))
        if rc:
            raise RuntimeError(err or "zstd failed")
        os.chmod(out + ".part", 0o600)
        os.rename(out + ".part", out)
        return out
    finally:
        for f in (part, raw + ".zst.part"):
            if os.path.exists(f):
                os.unlink(f)


def prune(dest, keep_days, dry, keep=None):
    """Delete run folders older than keep_days that carry this tool's marker. Never the newest one."""
    if not os.path.isdir(dest):
        return []
    runs = sorted(d for d in os.listdir(dest) if STAMP_DIR.match(d)
                  and os.path.isfile(os.path.join(dest, d, MARKER)) and not os.path.islink(os.path.join(dest, d)))
    if not runs:
        return []
    newest = runs[-1]
    cut = NOW - keep_days * 86400
    gone = []
    for d in runs:
        p = os.path.join(dest, d)
        if d == newest or p == keep:
            continue
        try:
            t = time.mktime(time.strptime(d[:13], "%Y%m%d-%H%M"))
        except ValueError:
            continue
        if t < cut:
            if not dry:
                shutil.rmtree(p, ignore_errors=True)
                if os.path.exists(p):
                    NOTES.append("could not fully delete %s" % p)
                    continue
            gone.append(p)
    return gone


# ---------------------------------------------------------------- verify

def stream_argv(p):
    if p.endswith(".gz"):
        return ["gzip", "-dc", p]
    if p.endswith(".zst"):
        return ZSTD() + ["-dc", "-q", p]
    return ["cat", p]


# Lines a restore test drops: they only pick the target database (or set ownership/privileges for
# roles that do not exist in the scratch setup). Everything else runs as the scratch user/role.
STRIP = re.compile(rb"^\s*(/\*!\d+\s*)?(USE\s|CREATE\s+DATABASE\s|\\connect\s|\\c\s|\\(un)?restrict\s|"
                   rb"GRANT\s|REVOKE\s|ALTER\s.*\sOWNER\s+TO\s)", re.I)
# Lines that make us refuse to restore-test at all: they reach outside one database or out to the shell.
DANGER = re.compile(rb"^\s*(/\*!\d+\s*)?(DROP\s+DATABASE|RESET\s+ROLE|SET\s+(ROLE|SESSION\s+AUTHORIZATION)|"
                    rb"(CREATE|DROP|ALTER|RENAME)\s+(USER|ROLE)\s|SET\s+GLOBAL\s|COPY\s.*\sPROGRAM\s|"
                    rb"\\(?!\.\s*$|connect\s|c\s|(un)?restrict\s))", re.I)
USE_NAME = re.compile(rb"^\s*(?:/\*!\d+\s*)?USE\s+`([^`]+)`", re.I)


def check(p):
    """Check that needs no database: decompresses / renders the whole file, looks for the end marker."""
    eng, name, fmt = identify(p)
    r = {"engine": eng, "db": name, "format": fmt}
    if fmt is None:
        r.update(ok=False, problem="not a recognised dump")
        return r
    if fmt == "sqlite":
        with tempfile.TemporaryDirectory(dir=A.get("tmp")) as td:
            if disk(td)["free"] < os.path.getsize(p) * 6 + (1 << 30):
                r.update(ok=None, problem="not checked: not enough scratch space")
                return r
            f = sqlite_copy(p, td)
            c = sqlite3.connect("file:%s?mode=ro" % f, uri=True)
            try:
                ic = c.execute("pragma integrity_check").fetchone()[0]
                tabs = [x[0] for x in c.execute("select name from sqlite_master where type='table'")]
                rows = sum(c.execute('select count(*) from "%s"' % t.replace('"', '""')).fetchone()[0] for t in tabs)
            except sqlite3.DatabaseError as e:
                ic, tabs, rows = str(e), [], 0
            finally:
                c.close()
        r.update(ok=ic == "ok", tables=len(tabs), rows=rows)
        if ic != "ok":
            r["problem"] = "integrity_check: " + ic[:200]
        return r
    if fmt == "pg_custom":
        if p.endswith((".gz", ".zst")):
            r.update(ok=False, problem="compressed custom-format dump: decompress before checking")
            return r
        rc, out, err = sh(PGRESTORE() + ["-l"], timeout=300, stdin_file=p)
        r["tables"] = sum(1 for ln in out.splitlines() if " TABLE DATA " in ln)
        n = sum(1 for ln in out.splitlines() if ln and not ln.startswith(";"))
        if rc or not n:
            r.update(ok=False, problem=err or "empty table of contents")
            return r
        # render the whole archive: proves the data section is readable, and finds statements we won't restore
        argv = PGRESTORE() + ["--no-owner", "--no-privileges", "-f", "-"]
        res = scan_sql(argv, p, fmt, stdin_file=p)
    else:
        res = scan_sql(stream_argv(p), p, fmt)
    r.update(res)
    return r


def scan_sql(argv, p, fmt, stdin_file=None):
    tables, tail, danger, uses = 0, b"", [], set()
    with errfile() as e, (open(stdin_file, "rb") if stdin_file else open(os.devnull, "rb")) as fin:
        pr = subprocess.Popen(argv, stdin=fin, stdout=subprocess.PIPE, stderr=e, start_new_session=True)
        dl = Deadline(A.get("timeout", 1800), [pr])
        try:
            for ln in pr.stdout:
                if ln.startswith(b"CREATE TABLE") and fmt != "pg_custom":
                    tables += 1
                if DANGER.match(ln) and len(danger) < 5:
                    danger.append(ln[:120].decode("utf-8", "replace").strip())
                m = USE_NAME.match(ln)
                if m:
                    uses.add(m.group(1))
                    if len(uses) == 2:
                        danger.append("dump holds more than one database")
                tail = (tail + ln)[-600:]
            rc = pr.wait()
        finally:
            dl.cancel()
            kill_all([pr])
        r = {"danger": danger}
        if fmt != "pg_custom":
            r["tables"] = tables
        if dl.hit:
            r.update(ok=False, problem="timed out reading the dump")
        elif rc:
            r.update(ok=False, problem="could not read the whole file: " + errtext(e))
        elif fmt == "mysql_sql" and b"Dump completed" not in tail:
            r.update(ok=False, problem="no end-of-dump marker: the dump was cut off")
        elif fmt in ("pg_sql", "pg_custom") and b"database dump complete" not in tail:
            r.update(ok=False, problem="no end-of-dump marker: the dump was cut off")
        else:
            r["ok"] = True
        return r


def sqlite_copy(p, td):
    f = os.path.join(td, "db")
    if p.endswith(".gz"):
        with gzip.open(p, "rb") as s, open(f, "wb") as d:
            shutil.copyfileobj(s, d)
    elif p.endswith(".zst"):
        rc, _, err = sh(ZSTD() + ["-dq", "-o", f, p], timeout=600)
        if rc:
            raise RuntimeError(err)
    else:
        shutil.copyfile(p, f)
    return f


def feed(src_argv, dst_argv, timeout, env=None):
    """src | filter | dst with a deadline. Refuses DANGER lines, drops STRIP lines."""
    procs, dl = [], None
    with errfile() as e1, errfile() as e2:
        try:
            src = subprocess.Popen(src_argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=e1,
                                   start_new_session=True)
            procs.append(src)
            dst = subprocess.Popen(dst_argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=e2, env=env,
                                   start_new_session=True)
            procs.append(dst)
            dl = Deadline(timeout, procs)
            try:
                for ln in src.stdout:
                    if DANGER.match(ln):
                        raise RuntimeError("refused statement in dump: %r" % ln[:80])
                    if not STRIP.match(ln):
                        dst.stdin.write(ln)
                dst.stdin.close()
            except BrokenPipeError:
                pass
            rs, rd = src.wait(), dst.wait()
        finally:
            if dl:
                dl.cancel()
            kill_all(procs)
        if dl.hit:
            raise RuntimeError("restore timed out after %ss" % timeout)
        if rs:
            raise RuntimeError("reading the dump failed: " + errtext(e1))
        if rd:
            raise RuntimeError("load failed: " + errtext(e2))


def data_dir_free(fmt):
    try:
        if fmt == "mysql_sql":
            rc, out, _ = sh(MYSQL() + ["-N", "-B", "-e", "select @@datadir"])
        else:
            rc, out, _ = sh(PSQL() + ["-At", "-d", "postgres", "-c", "show data_directory"])
        if not rc and out.strip():
            return disk(out.strip())["free"]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return disk("/var/lib")["free"]


def restore(p, r):
    """Load the dump into a scratch database as a scratch user/role that can reach nothing else,
    count tables, drop both. Production databases are not touched."""
    scratch = "vg_verify_" + secrets.token_hex(4)
    pw = secrets.token_hex(16)
    fmt = r["format"]
    t0 = time.time()
    timeout = A.get("timeout", 1800)
    made = []
    r["scratch"] = scratch
    try:
        if fmt == "mysql_sql":
            for what, q in (("db", "CREATE DATABASE `%s`" % scratch),
                            ("user", "CREATE USER '%s'@'localhost' IDENTIFIED BY '%s'" % (scratch, pw)),
                            (None, "GRANT ALL ON `%s`.* TO '%s'@'localhost'" % (scratch, scratch))):
                rc, _, err = sh(MYSQL() + ["-e", q])
                if rc:
                    raise RuntimeError(err)
                if what:
                    made.append(what)  # only what this call really created gets dropped
            env = dict(os.environ, MYSQL_PWD=pw)
            feed(stream_argv(p), MYSQL() + ["-u", scratch, "--binary-mode", scratch], timeout, env=env)
            rc, out, err = sh(MYSQL() + ["-N", "-B", "-e",
                              "select count(*), coalesce(sum(table_rows),0) from information_schema.tables "
                              "where table_schema='%s'" % scratch])
        else:
            rc, _, err = sh(PSQL() + ["-d", "postgres", "-c", "CREATE ROLE \"%s\" LOGIN PASSWORD '%s' NOSUPERUSER "
                                      "NOCREATEDB NOCREATEROLE NOINHERIT" % (scratch, pw)])
            if rc:
                raise RuntimeError(err)
            made.append("role")
            rc, _, err = sh(PSQL() + ["-d", "postgres", "-c", 'CREATE DATABASE "%s" OWNER "%s"' % (scratch, scratch)])
            if rc:
                raise RuntimeError(err)
            made.append("db")
            # Prefer logging in AS the scratch role over TCP (password auth): the restore then never holds
            # superuser rights. If local TCP login is not allowed, fall back to a session whose role is fixed
            # to the scratch role from the start (PGOPTIONS), as the admin.
            tcp = b("psql_tcp", ["psql", "-X", "-h", "127.0.0.1", "-U", scratch])
            tenv = dict(os.environ, PGPASSWORD=pw, PGOPTIONS="")
            try:
                use_tcp = sh(tcp + ["-At", "-d", scratch, "-c", "select 1"], env=tenv, timeout=20)[0] == 0
            except (OSError, subprocess.TimeoutExpired):
                use_tcp = False
            r["restore_as"] = "scratch login" if use_tcp else "admin session with role fixed to scratch"
            if fmt == "pg_custom" and use_tcp:
                rc, _, err = sh(b("pg_restore_tcp", ["pg_restore", "-h", "127.0.0.1", "-U", scratch]) +
                                ["--no-owner", "--no-privileges", "--exit-on-error", "-d", scratch],
                                timeout=timeout, stdin_file=p, env=tenv)
                if rc:
                    raise RuntimeError("pg_restore failed: " + err)
            elif fmt == "pg_sql" and use_tcp:
                feed(stream_argv(p), tcp + ["-q", "-v", "ON_ERROR_STOP=1", "-d", scratch], timeout, env=tenv)
            elif fmt == "pg_custom":
                # --role: everything runs as the scratch role, which owns nothing but the scratch database
                rc, _, err = sh(PGRESTORE() + ["--no-owner", "--no-privileges", "--exit-on-error",
                                               "--role", scratch, "-d", scratch], timeout=timeout, stdin_file=p,
                                  env=dict(os.environ, PGOPTIONS="-c role=%s" % scratch))
                if rc:
                    raise RuntimeError("pg_restore failed: " + err)
            else:
                # the session starts as the scratch role (RESET ROLE returns to it, too)
                feed(stream_argv(p), PSQL() + ["-q", "-v", "ON_ERROR_STOP=1", "-d", scratch], timeout,
                     env=dict(os.environ, PGOPTIONS="-c role=%s" % scratch))
            rc, out, err = sh(PSQL() + ["-At", "-d", scratch, "-c",
                              "select count(*), coalesce(sum(n_live_tup),0) from pg_stat_user_tables"])
            out = out.replace("|", "\t")
        if rc:
            raise RuntimeError("could not count restored tables: " + err)
        n, rows = (out.split() + ["0", "0"])[:2]
        r.update(restored_tables=int(n), restored_rows_estimate=int(float(rows)))
        want = r.get("tables") or 0
        r["restore_ok"] = r["restored_tables"] > 0 and r["restored_tables"] >= want if want else True
        if want and r["restored_tables"] < want:
            r["restore_error"] = "only %d of %d tables came back" % (r["restored_tables"], want)
    except Exception as e:
        r["restore_ok"] = False
        r["restore_error"] = str(e)[:300]
    finally:
        r["restore_seconds"] = round(time.time() - t0, 1)
        left = []

        def drop(what, argv_list):
            for argv in argv_list:
                try:
                    if not sh(argv)[0]:
                        return
                except Exception:
                    pass
            left.append(what)

        if fmt == "mysql_sql":
            if "user" in made:
                drop("user " + scratch, [MYSQL() + ["-e", "DROP USER IF EXISTS '%s'@'localhost'" % scratch]])
            if "db" in made:
                drop("database " + scratch, [MYSQL() + ["-e", "DROP DATABASE IF EXISTS `%s`" % scratch]])
        else:
            if "db" in made:
                drop("database " + scratch,
                     [PSQL() + ["-d", "postgres", "-c", 'DROP DATABASE IF EXISTS "%s" WITH (FORCE)' % scratch],
                      PSQL() + ["-d", "postgres", "-c", 'DROP DATABASE IF EXISTS "%s"' % scratch]])
            if "role" in made:
                drop("role " + scratch, [PSQL() + ["-d", "postgres", "-c", 'DROP ROLE IF EXISTS "%s"' % scratch]])
        if left:
            r["restore_ok"] = False
            r["cleanup_failed"] = left


def mode_verify():
    out = []
    for p in A["paths"]:
        if not os.path.isfile(p):
            out.append({"path": p, "ok": False, "problem": "no such file"})
            continue
        try:
            r = check(p)
        except Exception as e:
            r = {"ok": False, "problem": str(e)[:300]}
        r["path"] = p
        r["size"] = os.path.getsize(p)
        if A.get("restore") and r.get("ok") and r.get("format") not in ("sqlite", None):
            if r.get("danger"):
                r.update(restore_ok=False, restore_error="dump contains statements that reach outside one database "
                         "(%s): not restore-tested" % "; ".join(r["danger"][:2]))
            elif data_dir_free(r["format"]) < r["size"] * 15 + (3 << 30):
                r.update(restore_ok=False, restore_error="not enough free disk on the database server's data volume")
            else:
                restore(p, r)
        out.append(r)
    return {"results": out}


if __name__ == "__main__":
    try:
        res = {"status": mode_status, "run": mode_run, "verify": mode_verify}[A["mode"]]()
    except Exception as e:  # always answer with JSON
        res = {"fatal": "%s: %s" % (type(e).__name__, e)}
    res["notes"] = NOTES
    print(json.dumps(res))
