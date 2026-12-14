#!/usr/bin/env python3
"""
Log scanner that runs ON THE SERVER (vps-guard ships it over ssh as `python3 - ARGS`).
It reads the logs where they are and sends back only a compact JSON summary, so a
day of journal (hundreds of MB) never crosses the wire.

Read-only. Standard library only. Python 3.6+ (whatever the server has).

argv[1] is a JSON object:
  mode         "errors" | "http"
  since_min    minutes to look back
  units        ["app.service", ...] or [] for every unit       (errors)
  nginx_dir    default /var/log/nginx
  journalctl   default "journalctl"                             (tests point it at a fake)
  now          epoch seconds, default time.time()               (tests)
  top          rows per section, default 15
"""
import gzip
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
ERR_WORDS = re.compile(r"\b(Traceback|ERROR|CRITICAL|FATAL|Exception|panic|Unhandled|segfault|"
                       r"Out of memory|OOM|Killed process)\b")
EXC_LINE = re.compile(r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt|Warning|Timeout|Refused)\w*)(:.*)?$")
LIFECYCLE = re.compile(r"(Main process exited, code=\S+, status=\S+|Failed with result '[^']+'|"
                       r"Scheduled restart job, restart counter is at \d+|start request repeated too quickly|"
                       r"Out of memory|oom-kill|Killed process \d+)")
NOISE_UNITS = re.compile(r"^(ssh|sshd|cron|systemd-|user@|session-|getty|polkit|snapd|packagekit|"
                         r"unattended-upgrades|apt-|motd|fwupd|ufw|rsyslog|e2scrub)")
PROBE = re.compile(r"(?i)(wp-|wordpress|xmlrpc|\.env\b|/\.git|phpmyadmin|/cgi-bin|\.aws|/vendor/phpunit|"
                   r"/boaform|/actuator|/HNAP1|/setup\.cgi|phpinfo|/config\.(?:json|js|php|ya?ml)|\.(?:sql|bak|old|swp)\b|"
                   r"/owa/|/login\.action|/server-status|/\.DS_Store|\.(?:asp|aspx|jsp)\b)")
COMBINED = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(?:(\S+) (\S+)[^"]*|[^"]*)" (\d{3}) (\d+|-)'
                      r'(?: "[^"]*" "([^"]*)")?(?: (\d+\.\d+))?')
NGX_ERR = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] \d+#\d+: (?:\*\d+ )?(.*)$")


def norm(msg):
    """Collapse the parts of a message that change between occurrences."""
    m = ANSI.sub("", msg)
    m = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<uuid>", m, flags=re.I)
    m = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "<ip>", m)
    m = re.sub(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", "<hex>", m, flags=re.I)
    m = re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?", "<time>", m)
    m = re.sub(r"(?<![\w.])\d+(?:\.\d+)?(?![\w])", "<n>", m)
    m = re.sub(r"\s+", " ", m).strip()
    return m[:300]


def msg_text(v):
    if isinstance(v, list):  # journald sends non-UTF-8 / control-char messages as byte arrays
        try:
            v = bytes(x & 0xFF for x in v).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return ANSI.sub("", v if isinstance(v, str) else "")


class Groups:
    """Counts per key, bounded: past `cap` distinct keys new keys only bump `dropped`."""

    def __init__(self, cap=20000):
        self.g = {}
        self.cap = cap
        self.dropped = 0

    def add(self, key, ts, sample, **extra):
        e = self.g.get(key)
        if e is None and len(self.g) >= self.cap:
            self.dropped += 1
            return
        if e is None:
            e = self.g[key] = {"count": 0, "first": ts, "last": ts, "sample": sample[:400]}
            e.update(extra)
        e["count"] += 1
        if ts is not None:
            e["first"] = ts if e["first"] is None else min(e["first"], ts)
            e["last"] = ts if e["last"] is None else max(e["last"], ts)

    def top(self, n):
        rows = sorted(self.g.items(), key=lambda kv: (-kv[1]["count"], -(kv[1]["last"] or 0)))
        return ([dict(v, key=list(k) if isinstance(k, tuple) else k) for k, v in rows[:n]],
                len(rows) + (1 if self.dropped else 0), self.dropped)


# --------------------------------------------------------------------------- journal


def _prio(v):
    """journald may send a repeated field as a list; take the most severe usable value."""
    vals = v if isinstance(v, list) else [v]
    nums = [int(x) for x in vals if isinstance(x, str) and re.match(r"^[0-7]$", x)]
    return min(nums) if nums else None


def _str(v):
    if isinstance(v, list):
        v = next((x for x in v if isinstance(x, str)), "")
    return v if isinstance(v, str) else ""


KERNEL_OOM = re.compile(r"(Out of memory: Killed process \d+ \(([^)]*)\)|oom-kill:.*task=([^,\s]+)|"
                        r"Memory cgroup out of memory: Killed process \d+ \(([^)]*)\))")


def scan_journal(a, since, errors, lifecycle, notes):
    import tempfile
    explicit = bool(a.get("units"))
    cmd = [a.get("journalctl", "journalctl"), "--since", "@%d" % int(since), "-o", "json", "--no-pager",
           "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,UNIT,SYSLOG_IDENTIFIER,_PID,_TRANSPORT"]
    for u in a.get("units") or []:
        cmd += ["-u", u]
    errf = tempfile.TemporaryFile()
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errf)
    except OSError as e:
        notes.append("journal not read: %s" % e)
        return 0
    noisy = (lambda u: False) if explicit else (lambda u: bool(NOISE_UNITS.match(u)))
    tb = {}   # (unit, pid) -> {"ts", "frames": [...]} while a Python traceback is being collected

    def finish(key, unit, exc_line, ts):
        t = tb.pop(key)
        where = ""
        app_frames = [f for f in t["frames"] if "site-packages" not in f and "/lib/python" not in f]
        pick = (app_frames or t["frames"])[-1:] if t["frames"] else []
        if pick:
            mm = re.match(r'File "([^"]+)", line (\d+), in (\S+)', pick[0])
            where = ("%s:%s in %s" % (mm.group(1), mm.group(2), mm.group(3))) if mm else pick[0]
        exc = EXC_LINE.match(exc_line.strip())
        detail = re.sub(r"'[^']*'|\"[^\"]*\"", "'…'", exc.group(2)[1:].strip()) if exc and exc.group(2) else ""
        sig = (exc.group(1) + (": " + norm(detail) if detail else "")) if exc else norm(exc_line)
        errors.add((unit, "exception", sig, re.sub(r":\d+ in", " in", where)), t["ts"] or ts, exc_line.strip(),
                   where=where)

    def line(unit, key, ts, body, prio):
        """One physical log line. Tracebacks may arrive one line per entry or all in one entry."""
        tbm = re.search(r"Traceback \(most recent call last\)", body)
        if tbm:
            tb[key] = {"ts": ts, "frames": []}
            return
        if key in tb:
            if body.startswith((" ", "\t")) or not body.strip():
                st = body.strip()
                if st.startswith("File "):
                    tb[key]["frames"].append(st)
                return
            # the first unindented line after a traceback is the exception, unless it chains
            if body.startswith(("During handling", "The above exception")):
                return
            finish(key, unit, body, ts)
            return
        if (prio is not None and prio <= 3) or ERR_WORDS.search(body):
            if re.search(r"\b(INFO|DEBUG)\b", body[:60]) and not re.search(r"\b(ERROR|CRITICAL)\b", body):
                return  # an INFO line that merely mentions the word "error"
            errors.add((unit, "log", norm(body), ""), ts, body)

    n = 0
    for raw in p.stdout:
        n += 1
        try:
            r = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            continue
        if not isinstance(r, dict):
            continue
        msg = msg_text(r.get("MESSAGE"))
        if not msg:
            continue
        try:
            ts = int(_str(r.get("__REALTIME_TIMESTAMP")) or "0") / 1e6 or None
        except ValueError:
            ts = None
        if ts is not None and ts < since:
            continue
        unit = _str(r.get("_SYSTEMD_UNIT"))
        about = _str(r.get("UNIT"))
        prio = _prio(r.get("PRIORITY"))
        # kernel OOM kills carry no unit; name the killed process
        if not unit and not about:
            k = KERNEL_OOM.search(msg)
            src = "kernel" if _str(r.get("_TRANSPORT")) == "kernel" else (_str(r.get("SYSLOG_IDENTIFIER")) or "unknown")
            if k:
                victim = next((g for g in k.groups()[1:] if g), "?")
                lifecycle.add((src, "OOM killed %s" % victim), ts, msg)
            elif not explicit and ((prio is not None and prio <= 3) or (src != "kernel" and ERR_WORDS.search(msg))):
                errors.add((src, "log", norm(msg), ""), ts, msg)
            continue
        # systemd's own messages about a service: crashes, restarts, OOM
        if unit in ("init.scope", "") and about:
            m = LIFECYCLE.search(msg)
            if m and not noisy(about):
                lifecycle.add((about, norm(m.group(1))), ts, msg)
            continue
        if not unit or noisy(unit):
            continue
        key = (unit, _str(r.get("_PID")))
        for physical in msg.rstrip().split("\n"):
            line(unit, key, ts, physical.rstrip(), prio)
    p.stdout.close()
    rc = p.wait()
    errf.seek(0)
    err = errf.read().decode("utf-8", "replace").strip()
    errf.close()
    if rc != 0:
        notes.append("journalctl exit %d: %s" % (rc, err[:300]))
    for (unit, _pid), t in tb.items():  # traceback cut off at the window edge
        errors.add((unit, "exception", "(traceback without a final exception line)", ""), t["ts"], "")
    return n


# --------------------------------------------------------------------------- nginx


def log_files(d, pattern, since):
    """Current and rotated files that can hold lines newer than `since`, oldest first."""
    out = []
    try:
        names = os.listdir(d)
    except OSError:
        return out
    for n in names:
        m = re.match(r"^(%s)(?:\.(\d+))?(\.gz)?$" % pattern, n)
        if not m:
            continue
        p = os.path.join(d, n)
        try:
            if os.path.getmtime(p) < since:  # last written before the window: nothing new inside
                continue
        except OSError:
            continue
        out.append((m.group(1), int(m.group(2) or 0), p))
    out.sort(key=lambda x: (x[0], -x[1]))
    return out


def open_log(p):
    return gzip.open(p, "rt", encoding="utf-8", errors="replace") if p.endswith(".gz") \
        else open(p, "r", encoding="utf-8", errors="replace")


def scan_nginx_errors(a, since, errors, missing, notes, blocked):
    n = 0
    for _base, _rot, p in log_files(a.get("nginx_dir", "/var/log/nginx"), r"[\w.-]*error\.log", since):
        try:
            with open_log(p) as f:
                for line in f:
                    m = NGX_ERR.match(line)
                    if not m:
                        continue
                    try:
                        ts = time.mktime(datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").timetuple())
                    except ValueError:
                        continue
                    if ts < since:
                        continue
                    n += 1
                    level, rest = m.group(2), m.group(3)
                    # group by the server block nginx chose (stable), not the client's Host header
                    sv = re.search(r", server: ([^,]+)", rest)
                    hh = re.search(r', host: "([^"]+)"', rest)
                    host = sv.group(1).strip() if sv and sv.group(1).strip() not in ("", "_") \
                        else (hh.group(1) if hh else "-")
                    up = re.search(r', upstream: "([^"]+)"', rest)
                    what = rest.split(", client:")[0]
                    if re.search(r'open\(\) ".*" failed \(2: No such file', what) or "is not found (2:" in what:
                        missing.add((host,), ts, what)
                        continue
                    if level in ("notice", "info", "debug"):
                        continue
                    if what.startswith(("access forbidden by rule", "limiting requests", "limiting connections")):
                        blocked.add((host, norm(what)), ts, what)  # nginx doing its job: deny rules, rate limits
                        continue
                    if up:
                        um = re.match(r"^(\w+://[^/]+)", up.group(1))
                        up_origin = um.group(1) if um else up.group(1)
                    else:
                        up_origin = ""
                    sig = norm(re.sub(r'"/[^"]*"', '"<path>"', what))
                    errors.add(("nginx " + host, level, sig, up_origin), ts, line.strip(), upstream=up_origin)
        except (OSError, EOFError) as e:
            notes.append("could not read %s: %s" % (p, e))
    return n


def norm_path(path):
    path = path.split("?", 1)[0]
    path = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27,}", "/:uuid", path, flags=re.I)
    path = re.sub(r"/\d+(?=/|$)", "/:n", path)
    path = re.sub(r"/[0-9a-f]{16,}(?=/|$)", "/:hex", path, flags=re.I)
    return path[:160]


def scan_access(a, since, notes, top):
    files = log_files(a.get("nginx_dir", "/var/log/nginx"), r"[\w.-]*access\.log", since)
    per_file = {}
    s5, s4, probes_ip, ips, slow = Groups(), Groups(), {}, {}, Groups()
    minute = {}
    total = 0
    probes = 0
    has_rt = False
    for base, _rot, p in files:
        pf = per_file.setdefault(base, {"requests": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0})
        try:
            with open_log(p) as f:
                for line in f:
                    m = COMBINED.match(line)
                    if not m:
                        continue
                    try:
                        dt = datetime.strptime(m.group(2).split()[0], "%d/%b/%Y:%H:%M:%S")
                        off = m.group(2).split()[1] if " " in m.group(2) else "+0000"
                        sign = -1 if off.startswith("-") else 1
                        ts = (dt - datetime(1970, 1, 1)).total_seconds() - sign * (int(off[1:3]) * 3600 + int(off[3:5]) * 60)
                    except (ValueError, IndexError):
                        continue
                    if ts < since:
                        continue
                    ip, status = m.group(1), int(m.group(5))
                    meth, path = m.group(3) or "-", m.group(4) or "-"   # "-": no request line (bad client)
                    total += 1
                    pf["requests"] += 1
                    cls = "%dxx" % (status // 100)
                    if cls in pf:
                        pf[cls] += 1
                    if ip in ips or len(ips) < 200000:
                        ips[ip] = ips.get(ip, 0) + 1
                    mk = int(ts // 60)
                    minute[mk] = minute.get(mk, 0) + 1
                    probe = bool(PROBE.search(path))
                    if probe:
                        probes += 1
                        if ip in probes_ip or len(probes_ip) < 50000:
                            probes_ip[ip] = probes_ip.get(ip, 0) + 1
                    np_ = norm_path(path)
                    if status >= 500:
                        s5.add((base, meth, np_), ts, "%s %s %d" % (meth, path[:200], status), status=status)
                    elif status >= 400 and not probe and status not in (401, 403, 429):
                        s4.add((base, meth, np_, status), ts, "%s %s" % (meth, path[:200]))
                    if m.group(8):
                        has_rt = True
                        rt = float(m.group(8))
                        if rt >= 2.0:
                            slow.add((base, meth, np_), ts, "%.1fs %s %s" % (rt, meth, path[:200]), worst=rt)
        except (OSError, EOFError) as e:
            notes.append("could not read %s: %s" % (p, e))
    peak = max(minute.items(), key=lambda kv: kv[1]) if minute else None
    return {
        "files": per_file, "requests": total,
        "peak_per_minute": peak[1] if peak else 0, "peak_at": peak[0] * 60 if peak else None,
        "status_5xx": s5.top(top), "status_4xx": s4.top(top),
        "slow": slow.top(top) if has_rt else None,
        "probes": probes,
        "probe_ips": sorted(probes_ip.items(), key=lambda kv: -kv[1])[:top],
        "top_ips": sorted(ips.items(), key=lambda kv: -kv[1])[:top],
        "has_host": False,
    }


def main():
    a = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
    now = float(a.get("now") or time.time())
    since = now - 60 * int(a.get("since_min", 60))
    top = int(a.get("top", 15))
    notes = []
    if a.get("mode") == "http":
        res = scan_access(a, since, notes, top)
    else:
        errors, lifecycle, missing, blocked = Groups(), Groups(), Groups(), Groups()
        jn = scan_journal(a, since, errors, lifecycle, notes) if a.get("journal", True) else 0
        nn = scan_nginx_errors(a, since, errors, missing, notes, blocked) if not a.get("units") else 0
        res = {"errors": errors.top(top), "lifecycle": lifecycle.top(top), "missing_files": missing.top(top),
               "blocked": blocked.top(top),
               "journal_lines": jn, "nginx_lines": nn}
    res.update({"since": since, "now": now, "notes": notes})
    sys.stdout.write(json.dumps(res))


if __name__ == "__main__":
    main()
