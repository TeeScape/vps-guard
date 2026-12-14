"""backup_status / backup_run / backup_verify: ship dbscan.py to the server, run it there, format the result."""
import json
import os
import re
import shlex


HERE = os.path.dirname(os.path.abspath(__file__))
TARGET_RE = re.compile(r"^(mariadb|postgres):[A-Za-z0-9_.$-]{1,64}$|^sqlite:/[^\x00\n]+$")


def remote_script(args):
    with open(os.path.join(HERE, "dbscan.py"), encoding="utf-8") as f:
        src = f.read()
    term = "__VG_DBSCAN_EOF__"
    assert term not in src
    return "python3 - %s <<'%s'\n%s\n%s\n" % (shlex.quote(json.dumps(args)), term, src, term)


def run(ssh, args, timeout):
    out = ssh(remote_script(args), timeout=timeout)
    try:
        r = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise RuntimeError("database scan returned no result: %s" % out.strip()[-400:])
    if r.get("fatal"):
        raise RuntimeError("database scan failed on the server: %s" % r["fatal"])
    return r


def base_args(p, cfg_extra):
    a = {"apps_root": p["apps_root"], "dest": p["db_backups"],
         "db_roots": [p["apps_root"], p["www_root"], "/opt", "/srv"],
         "backup_roots": ["/var/backups", "/root/backups", p["apps_root"], "/opt", "/srv"]}
    a.update(cfg_extra or {})
    return a


def size(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return ("%d %s" if u == "B" else "%.1f %s") % (n, u)
        n /= 1024


def age(sec):
    h = sec / 3600
    return "%dm" % (sec // 60) if h < 1 else ("%.0fh" % h if h < 48 else "%.0fd" % (h / 24))


def classify(d, now, max_age_h):
    if not d.get("latest"):
        return "NONE"
    if d["latest"].get("complete") is False:
        return "BROKEN"
    return "STALE" if now - d["latest"]["mtime"] > max_age_h * 3600 else "OK"


def label(d):
    return "%s:%s" % (d["engine"], d["name"])


def tool_backup_status(ssh, args, p, extra=None):
    max_age = args.get("max_age_hours", 36)
    if not isinstance(max_age, (int, float)) or not 1 <= max_age <= 24 * 30:
        raise ValueError("max_age_hours must be 1-720")
    a = base_args(p, extra)
    a.update(mode="status", window_days=max(8, int(max_age / 24) + 2))
    r = run(ssh, a, timeout=600)
    now = r["now"]
    for d in r["dbs"]:
        d["status"] = classify(d, now, max_age)
    return {"content": [{"type": "text", "text": format_status(r, max_age)}], "structuredContent": r}


def format_status(r, max_age):
    now = r["now"]
    dbs = r["dbs"]
    order = {"NONE": 0, "BROKEN": 1, "STALE": 2, "OK": 3}
    dbs.sort(key=lambda d: (order[d["status"]], d.get("test", False), d["engine"], d["name"]))
    cnt = {k: sum(1 for d in dbs if d["status"] == k) for k in order}
    dk = r["disk"]
    pct = 100 * (dk["total"] - dk["free"]) / dk["total"] if dk["total"] else 0
    L = ["%d databases: %d with no backup, %d whose latest backup is unusable, %d stale (> %sh), %d backed up. "
         "Disk %s: %s free (%.0f%% used)."
         % (len(dbs), cnt["NONE"], cnt["BROKEN"], cnt["STALE"], max_age, cnt["OK"], dk["path"], size(dk["free"]), pct)]
    if pct >= 90:
        L.append("WARNING: disk is %.0f%% full — backups will fill it; prune or move old backups first." % pct)
    for st, title in (("NONE", "No backup found"), ("BROKEN", "Latest backup fails its check"), ("STALE", "Backup too old"), ("OK", "Backed up")):
        rows = [d for d in dbs if d["status"] == st]
        if not rows:
            continue
        L += ["", "%s:" % title]
        for d in rows:
            lt = d.get("latest")
            extra = "" if not lt else "  last %s ago → %s (%s%s)" % (
                age(now - lt["mtime"]), lt["path"], size(lt["size"]), ", matched by file name" if lt.get("by_name") else "") + (
                " — " + str(lt.get("problem")) if lt.get("complete") is False else "")
            nm = d["name"] if len(d["name"]) <= 52 else "…" + d["name"][-51:]
            L.append("  %-9s %-52s %9s%s%s" % (d["engine"], nm, size(d["size"]),
                                              "  [test db]" if d.get("test") else "", extra))
    if r.get("unmatched"):
        L += ["", "Backup files that match no live database (renamed/dropped DB, or name not in the dump):"]
        for b in sorted(r["unmatched"], key=lambda x: -x["mtime"])[:15]:
            L.append("  %s  %s ago  %s" % (b["path"], age(now - b["mtime"]), size(b["size"])))
    for n in r.get("notes") or []:
        L.append("note: " + n)
    L += ["", "backup_run with targets [\"uncovered\"] dumps every NONE/STALE database (mode='test' first)."]
    return "\n".join(L)


def tool_backup_run(ssh, args, p, extra=None):
    mode = args.get("mode", "test")
    if mode not in ("test", "apply"):
        raise ValueError("mode must be test or apply")
    targets = args.get("targets") or []
    if not isinstance(targets, list) or not targets or not all(isinstance(t, str) for t in targets):
        raise ValueError('targets must be a list like ["uncovered"] or ["mariadb:dis_db", "sqlite:/home/deploy/x/data/x.db"]')
    keep = args.get("keep_days", 7)
    if not isinstance(keep, int) or not 1 <= keep <= 90:
        raise ValueError("keep_days must be 1-90")
    include_test = bool(args.get("include_test", False))
    max_mb = args.get("max_size_mb", 1024)
    if not isinstance(max_mb, (int, float)) or max_mb <= 0:
        raise ValueError("max_size_mb must be positive")
    max_age = args.get("max_age_hours", 36)
    a = base_args(p, extra)
    a.update(mode="status", window_days=max(8, int(max_age / 24) + 2))
    st = run(ssh, a, timeout=600)
    known = {label(d): d for d in st["dbs"]}
    chosen = []
    for t in targets:
        if t == "uncovered":
            chosen += [d for d in st["dbs"] if classify(d, st["now"], max_age) != "OK"
                       and (include_test or not d.get("test")) and not d["name"].startswith("vg_verify_")]
        elif t == "all":
            chosen += [d for d in st["dbs"] if include_test or not d.get("test")]
        elif TARGET_RE.match(t):
            if t not in known:
                raise ValueError("%s is not a database on the server (see backup_status)" % t)
            chosen.append(known[t])
        else:
            raise ValueError("bad target %r" % t)
    seen, uniq, skipped = set(), [], []
    named = set(t for t in targets if t not in ("uncovered", "all"))
    for d in chosen:
        if label(d) in seen:
            continue
        if d["size"] > max_mb * 1048576 and label(d) not in named:
            seen.add(label(d))
            skipped.append("%s (%s)" % (label(d), size(d["size"])))
            continue
        if label(d) not in seen:
            seen.add(label(d))
            uniq.append({"engine": d["engine"], "name": d["name"], "size": d["size"]})
    note = ("\nSkipped as larger than max_size_mb=%s (name them explicitly to include): %s"
            % (max_mb, ", ".join(skipped))) if skipped else ""
    if not uniq:
        return {"content": [{"type": "text", "text": "Nothing to back up: every database already has a fresh backup." + note}]}
    a = base_args(p, extra)
    a.update(mode="run", targets=uniq, keep_days=keep, apply=mode == "apply")
    r = run(ssh, a, timeout=3600)
    r["skipped"] = skipped
    return {"content": [{"type": "text", "text": format_run(r, mode) + note}], "structuredContent": r}


def format_run(r, mode):
    L = []
    if r.get("refused"):
        return "Refused: %s. Nothing was written." % r["refused"]
    if mode == "test":
        L.append("Plan (mode=test, nothing written): dump %d database(s) into %s, ~%s before compression; "
                 "%s free on disk%s." % (len(r["targets"]), r["dir"], size(r["estimate"]), size(r["disk"]["free"]),
                                        "" if r.get("compress") else " (zstd missing: dumps stay uncompressed)"))
        for t in r["targets"]:
            L.append("  %-9s %s  %s" % (t["engine"], t["name"], size(t["size"])))
        if r.get("pruned"):
            L.append("Would delete %d old run(s) past keep_days: %s" % (len(r["pruned"]), ", ".join(r["pruned"])))
        L.append("Run again with mode='apply' to write the backups.")
        return "\n".join(L)
    res = r.get("results") or []
    bad = [x for x in res if x.get("error") or not (x.get("check") or {}).get("ok")]
    L.append("Backed up %d of %d database(s) into %s." % (len(res) - len(bad), len(res), r["dir"]))
    for x in res:
        if x.get("error"):
            L.append("  FAIL  %-9s %s — %s" % (x["engine"], x["name"], x["error"]))
        else:
            c = x.get("check") or {}
            L.append("  %s  %-9s %s → %s (%s, %ss)%s" % ("ok  " if c.get("ok") else "BAD ", x["engine"], x["name"],
                                                       os.path.basename(x["path"]), size(x["size"]), x["seconds"],
                                                       "" if c.get("ok") else " — " + str(c.get("problem"))))
    if r.get("pruned"):
        L.append("Deleted %d old run(s): %s" % (len(r["pruned"]), ", ".join(r["pruned"])))
    L.append("Prove they restore: backup_verify with restore=true on these paths.")
    return "\n".join(L)


def tool_backup_verify(ssh, args, p, extra=None):
    paths = args.get("paths") or []
    if not isinstance(paths, list) or not paths or not all(isinstance(x, str) and x.startswith("/") for x in paths):
        raise ValueError("paths must be a list of absolute paths on the server")
    if len(paths) > 30:
        raise ValueError("at most 30 files per call")
    restore = bool(args.get("restore", False))
    a = base_args(p, extra)
    a.update(mode="verify", paths=paths, restore=restore)
    r = run(ssh, a, timeout=3600)
    return {"content": [{"type": "text", "text": format_verify(r, restore)}], "structuredContent": r}


def format_verify(r, restore):
    res = r["results"]
    good = [x for x in res if x.get("ok") and (not restore or x.get("format") == "sqlite" or x.get("restore_ok"))]
    L = ["%d of %d backup(s) verified%s." % (len(good), len(res),
                                             " by restoring into a scratch database" if restore else
                                             " (file check only; restore=true loads each into a scratch DB)")]
    for x in res:
        what = []
        if x.get("tables") is not None:
            what.append("%d tables" % x["tables"])
        if x.get("rows") is not None:
            what.append("%d rows" % x["rows"])
        if x.get("restored_tables") is not None:
            what.append("restored %d tables, ~%d rows in %ss" % (x["restored_tables"], x.get("restored_rows_estimate", 0),
                                                                 x.get("restore_seconds")))
        ok = x.get("ok") and (not restore or x.get("format") == "sqlite" or x.get("restore_ok"))
        prob = x.get("problem") or x.get("restore_error") or ""
        L.append("  %s  %s  [%s%s] %s%s" % ("ok  " if ok else "FAIL", x["path"], x.get("format") or "?",
                                           (" " + x["db"]) if x.get("db") else "", ", ".join(what),
                                           (" — " + prob) if prob else ""))
        if x.get("restore_warnings"):
            L.append("        pg_restore warnings: %s" % x["restore_warnings"][-200:])
    for n in r.get("notes") or []:
        L.append("note: " + n)
    return "\n".join(L)


TOOLS = [
    {"name": "backup_status",
     "description": "Read-only. Every database on the server — MariaDB, PostgreSQL and SQLite files under the app "
                    "roots — and whether a recent backup of it exists anywhere (existing cron/timer backups count: "
                    "dumps are matched to databases by their content). Lists databases with no backup or a stale "
                    "one, backup files that match nothing, and free disk.",
     "inputSchema": {"type": "object", "properties": {
         "max_age_hours": {"type": "number", "description": "A backup older than this is stale (default 36)."}},
         "additionalProperties": False}},
    {"name": "backup_run",
     "description": "Dump databases into the vps-guard backup folder (default /var/backups/vps-guard/db/<YYYYmmdd-HHMM>/, "
                    "root-only): MariaDB with --single-transaction, PostgreSQL as pg_dump -Fc, SQLite via the online "
                    "backup API; compressed with zstd and checked after writing. Only reads the databases. "
                    "mode='test' (default) shows the plan and writes nothing; mode='apply' writes — only with the "
                    "user's go-ahead. Refuses if the disk would drop below its reserve. Deletes only its own runs "
                    "older than keep_days, never the newest.",
     "inputSchema": {"type": "object", "properties": {
         "targets": {"type": "array", "items": {"type": "string"},
                     "description": "\"uncovered\" (no, stale or broken backup), \"all\", or engine:name such as "
                                    "\"mariadb:dis_db\", \"postgres:fa\", \"sqlite:/home/deploy/app/data/app.db\"."},
         "mode": {"type": "string", "enum": ["test", "apply"]},
         "keep_days": {"type": "integer", "description": "Delete this tool's runs older than this (default 7)."},
         "max_size_mb": {"type": "number", "description": "With \"uncovered\"/\"all\": skip databases bigger "
                                                          "than this (default 1024). Named targets are never skipped."},
         "include_test": {"type": "boolean", "description": "Also back up databases whose name looks like a test DB."},
         "max_age_hours": {"type": "number", "description": "For \"uncovered\": what counts as stale (default 36)."}},
         "required": ["targets"], "additionalProperties": False}},
    {"name": "backup_verify",
     "description": "Check backup files on the server. Always: decompress fully, find the end-of-dump marker, count "
                    "tables; SQLite copies get PRAGMA integrity_check and row counts. restore=true also loads each "
                    "MariaDB/PostgreSQL dump into a scratch database vg_verify_<random> (USE/\\connect lines are "
                    "stripped so nothing else is touched), counts what came back, then drops it — that writes to "
                    "the database server, so ask first.",
     "inputSchema": {"type": "object", "properties": {
         "paths": {"type": "array", "items": {"type": "string"}, "description": "Absolute paths of backup files."},
         "restore": {"type": "boolean", "description": "Prove it restores (scratch DB, dropped after). Default false."}},
         "required": ["paths"], "additionalProperties": False}},
]
