"""log_errors / http_stats: ship logscan.py to the server, run it there, format the summary."""
import json
import os
import re
import shlex
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_MIN = 7 * 24 * 60
UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]+$")


def parse_since(v, default="1h"):
    v = (v or default).strip().lower()
    m = re.match(r"^(\d+)\s*(m|min|h|d)$", v)
    if not m:
        raise ValueError("since must look like 30m, 2h or 1d")
    n = int(m.group(1)) * {"m": 1, "min": 1, "h": 60, "d": 1440}[m.group(2)]
    if not 1 <= n <= MAX_MIN:
        raise ValueError("since must be between 1m and 7d")
    return n


def remote_script(args):
    with open(os.path.join(HERE, "logscan.py"), encoding="utf-8") as f:
        src = f.read()
    term = "__VG_LOGSCAN_EOF__"
    assert term not in src
    return "python3 - %s <<'%s'\n%s\n%s\n" % (shlex.quote(json.dumps(args)), term, src, term)


def run(ssh, args, timeout):
    out = ssh(remote_script(args), timeout=timeout)
    try:
        return json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise RuntimeError("log scan returned no summary: %s" % out.strip()[-400:])


def _t(ts):
    return time.strftime("%m-%d %H:%M", time.localtime(ts)) if ts else "?"


def _span(e):
    return _t(e["first"]) if _t(e["first"]) == _t(e["last"]) else "%s → %s" % (_t(e["first"]), _t(e["last"]))


def format_errors(r, since_min):
    errs, n_err, d_err = r["errors"]
    life, n_life, _ = r["lifecycle"]
    miss, n_miss, _ = r["missing_files"]
    blk, n_blk, _ = r.get("blocked") or ([], 0, 0)
    L = ["Last %s: %d error group(s), %d service crash/restart group(s) (scanned %d journal + %d nginx lines)."
         % (_dur(since_min), n_err, n_life, r["journal_lines"], r["nginx_lines"])]
    if life:
        L += ["", "Services crashing / restarting:"]
        for e in life:
            L.append("  %5d×  %s — %s  (%s)" % (e["count"], e["key"][0], e["key"][1], _span(e)))
    if errs:
        L += ["", "Errors (most frequent first):"]
        for e in errs:
            src, kind, sig, extra = e["key"]
            L.append("  %5d×  %s  %s%s  (%s)" % (e["count"], src, sig[:160],
                                                 ("  @ " + extra) if extra else "", _span(e)))
            if kind == "exception" and e.get("where"):
                L.append("          at %s" % e["where"])
        if n_err > len(errs):
            L.append("  … %d more group(s)" % (n_err - len(errs)))
        if d_err:
            L.append("  (%d lines not grouped: more than 20000 distinct errors — narrow `since` or `units`)" % d_err)
    if not errs and not life:
        L += ["", "No errors and no crashes in this window."]
    if blk:
        L += ["", "Blocked by nginx rules / rate limits (bots, not bugs): %d group(s), %d hits — top: %s"
              % (n_blk, sum(e["count"] for e in blk),
                 ", ".join("%s %d" % (e["key"][0], e["count"]) for e in blk[:4]))]
    if miss:
        L += ["Missing static files (404 logged as error): " +
              ", ".join("%s %d" % (e["key"][0], e["count"]) for e in miss[:6])]
    for n in r.get("notes") or []:
        L.append("note: " + n)
    return "\n".join(L)


def _dur(m):
    return "%dd" % (m // 1440) if m % 1440 == 0 else "%dh" % (m // 60) if m % 60 == 0 else "%dm" % m


def format_http(r, since_min):
    s5, n5, d5 = r["status_5xx"]
    s4, n4, d4 = r["status_4xx"]
    tot = r["requests"]
    f = r["files"]
    five = sum(v["5xx"] for v in f.values())
    L = ["Last %s: %d requests, %d 5xx (%.2f%%), peak %d/min at %s. %d bot probe requests."
         % (_dur(since_min), tot, five, 100.0 * five / tot if tot else 0, r["peak_per_minute"],
            _t(r["peak_at"]), r["probes"])]
    L.append("By log file: " + "; ".join("%s %d (5xx %d, 4xx %d)" % (k, v["requests"], v["5xx"], v["4xx"])
                                         for k, v in sorted(f.items(), key=lambda kv: -kv[1]["requests"])))
    L.append("(nginx's default log format has no Host, so requests in the shared access.log are not split by site; "
             "log_errors shows the site for upstream failures.)")
    if s5:
        L += ["", "5xx by path:"]
        for e in s5:
            L.append("  %5d×  %s %s  [%s]  last %s" % (e["count"], e["key"][1], e["key"][2], e["status"], _t(e["last"])))
        if n5 > len(s5):
            L.append("  … %d more path(s)" % (n5 - len(s5)))
        if d5:
            L.append("  INCOMPLETE: %d 5xx lines past 20000 distinct paths were not ranked — narrow `since`" % d5)
    if s4:
        L += ["", "4xx that are not bot probes (broken links, bad clients):"]
        for e in s4[:10]:
            L.append("  %5d×  %d %s %s" % (e["count"], e["key"][3], e["key"][1], e["key"][2]))
        if d4:
            L.append("  INCOMPLETE: %d 4xx lines past 20000 distinct paths were not ranked" % d4)
    if r.get("slow"):
        sl = r["slow"][0]
        if sl:
            L += ["", "Slow (≥2s):"] + ["  %5d×  %s %s  worst %.1fs" % (e["count"], e["key"][1], e["key"][2], e["worst"])
                                         for e in sl]
    if r["probe_ips"]:
        L += ["", "Top probing IPs: " + ", ".join("%s %d" % (ip, n) for ip, n in r["probe_ips"][:8])]
    for n in r.get("notes") or []:
        L.append("note: " + n)
    return "\n".join(L)


def tool_log_errors(ssh, args, nginx_dir="/var/log/nginx"):
    m = parse_since(args.get("since"), "1h")
    units = args.get("units") or []
    if not isinstance(units, list) or not all(isinstance(u, str) and UNIT_RE.match(u) for u in units):
        raise ValueError("units must be a list of systemd unit names")
    units = [u if "." in u else u + ".service" for u in units]
    top = args.get("top", 15)
    if not isinstance(top, int) or not 1 <= top <= 100:
        raise ValueError("top must be 1-100")
    r = run(ssh, {"mode": "errors", "since_min": m, "units": units, "top": top, "nginx_dir": nginx_dir}, timeout=60 + m // 6)
    return {"content": [{"type": "text", "text": format_errors(r, m)}], "structuredContent": r}


def tool_http_stats(ssh, args, nginx_dir="/var/log/nginx"):
    m = parse_since(args.get("since"), "1h")
    top = args.get("top", 15)
    if not isinstance(top, int) or not 1 <= top <= 100:
        raise ValueError("top must be 1-100")
    r = run(ssh, {"mode": "http", "since_min": m, "top": top, "nginx_dir": nginx_dir}, timeout=60 + m // 20)
    return {"content": [{"type": "text", "text": format_http(r, m)}], "structuredContent": r}


SINCE = {"type": "string", "description": "How far back: 30m, 1h (default), 24h, 7d (max)."}
TOP = {"type": "integer", "description": "Rows per section (default 15)."}
TOOLS = [
    {"name": "log_errors",
     "description": "Read-only. What went wrong on the server recently, grouped: Python tracebacks (exception + "
                    "the app's own frame), ERROR/CRITICAL lines from every service's journal, services that "
                    "crashed or keep restarting (systemd), and nginx upstream failures per site (502s, timeouts, "
                    "refused). Bot probes blocked by nginx and missing static files are summarised separately. "
                    "The logs are scanned on the server; only the summary comes back.",
     "inputSchema": {"type": "object", "properties": {
         "since": SINCE,
         "units": {"type": "array", "items": {"type": "string"},
                   "description": "Only these systemd units (e.g. [\"hifi\"]). Default: all."},
         "top": TOP}, "additionalProperties": False}},
    {"name": "http_stats",
     "description": "Read-only. Traffic from the nginx access logs: requests and 5xx rate, 5xx by path, 4xx "
                    "that are not bot probes (broken links), slow requests when $request_time is logged, peak "
                    "per minute, and the IPs probing for .env/.git/wp-admin.",
     "inputSchema": {"type": "object", "properties": {"since": SINCE, "top": TOP}, "additionalProperties": False}},
]
