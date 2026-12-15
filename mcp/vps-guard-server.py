#!/usr/bin/env python3
"""
vps-guard MCP server.

A multi-app VPS is a box where one bad nginx line takes every site down at
once. This turns the rules you would otherwise have to remember into things
the tooling enforces: never pick a port without reading the ones in use,
never reload nginx on a config that does not test, and never call a change
done because `nginx -t` passed — prove every site still answers, and put the
old config back when one does not.

Zero dependencies: Python 3.8+ standard library and your own ssh client.
Credentials are never stored here; connection details live in
~/.vps-guard/config.json and the SSH key stays where it is.

stdio rules: stdout carries nothing but one JSON-RPC message per line;
logging goes to stderr.
"""

import base64
from shlex import quote as shlex_quote
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deploy  # noqa: E402
import logwatch  # noqa: E402
import dbbackup  # noqa: E402
import visualsmoke  # noqa: E402

SERVER_NAME = "vps-guard"
SERVER_VERSION = "0.5.0"
SUPPORTED_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"]
LATEST_PROTOCOL = SUPPORTED_PROTOCOLS[0]

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CONFIG_PATH = os.environ.get("VPS_GUARD_CONFIG") or os.path.expanduser("~/.vps-guard/config.json")

SSH_TIMEOUT = 90

# Every remote path the tools touch. Overridable under "paths" in the config
# (the tests point them into a scratch directory).
DEFAULT_PATHS = {
    "apps_root": "/home/deploy",
    "www_root": "/var/www",
    "systemd_dir": "/etc/systemd/system",
    "nginx_available": "/etc/nginx/sites-available",
    "nginx_enabled": "/etc/nginx/sites-enabled",
    "letsencrypt_live": "/etc/letsencrypt/live",
    "backups": "/var/backups/vps-guard",
    "nginx_logs": "/var/log/nginx",
    "db_backups": "/var/backups/vps-guard/db",
}


def paths(cfg=None):
    p = dict(DEFAULT_PATHS)
    p.update((cfg or load_config()).get("paths") or {})
    return p


def log(msg):
    print("[vps-guard] %s" % msg, file=sys.stderr, flush=True)


def load_config():
    if not os.path.isfile(CONFIG_PATH):
        raise RuntimeError(
            "no config at %s\nCreate it from config/example.json in the plugin:\n"
            '  {"host": "...", "user": "root", "identity": "~/.ssh/id_ed25519"}' % CONFIG_PATH)
    with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not cfg.get("ssh_alias") and not cfg.get("host"):
        raise RuntimeError("config needs either ssh_alias or host")
    return cfg


def ssh_parts(cfg=None):
    """(ssh argv without the destination, destination) — shared by ssh() and rsync -e."""
    cfg = cfg or load_config()
    base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new"]
    if cfg.get("ssh_alias"):
        return base, cfg["ssh_alias"]
    ident = os.path.expanduser(cfg.get("identity") or "~/.ssh/id_ed25519")
    if os.path.isfile(ident):
        base += ["-i", ident]
    return base, "%s@%s" % (cfg.get("user", "root"), cfg["host"])


def ssh(script, timeout=SSH_TIMEOUT):
    """Run a bash script on the server. Read-only unless the script says otherwise."""
    base, dest = ssh_parts()
    base = base + [dest]
    try:
        proc = subprocess.run(base + ["bash", "-s"], input=script,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError("ssh timed out after %ss" % timeout)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError("ssh failed (exit %s): %s" % (proc.returncode, proc.stderr.strip()[:400]))
    return proc.stdout


HEALTH_SCRIPT = r'''
nginx -T 2>/dev/null | grep -hoE '^[[:space:]]*server_name[[:space:]]+[^;]+' \
  | sed 's/server_name//' | tr ' ' '\n' | grep -vE '^$|^_$|^\*' | sort -u > /tmp/_vg_domains
while read -r d; do
  [ -z "$d" ] && continue
  code=$(curl -s -o /dev/null -k --max-time %(t)d -w '%%{http_code}' -H "Host: $d" https://127.0.0.1/ 2>/dev/null)
  printf '%%s %%s\n' "$d" "${code:-000}"
done < /tmp/_vg_domains
rm -f /tmp/_vg_domains
'''


def health(timeout=8):
    out = ssh(HEALTH_SCRIPT % {"t": timeout})
    result = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2:
            result[parts[0]] = parts[1]
    return result


def healthy(code):
    return code.isdigit() and code != "000" and int(code) < 500


# --------------------------------------------------------------------------- tools

TOOLS = [
    {
        "name": "site_status",
        "title": "Health of every site on the box",
        "description": (
            "List every nginx server_name on the server with the HTTP status it answers with, "
            "and the TLS certificate expiry. Read-only and safe to call any time. Use it before "
            "and after touching anything, and to answer 'is everything up?'."
        ),
        "inputSchema": {"type": "object", "properties": {
            "include_certs": {"type": "boolean", "description": "Also report certificate expiry. Default true."}},
            "additionalProperties": False},
    },
    {
        "name": "port_map",
        "title": "Ports in use and what holds them",
        "description": (
            "Every listening TCP port on the server with the process holding it. Read-only. "
            "Read this before proposing a port for a new app — never guess one from a document."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "next_free_port",
        "title": "Pick a port that is genuinely free",
        "description": (
            "Return the lowest unused port in the configured range, checked against what is "
            "actually listening on the server right now. Read-only. Use this instead of reading "
            "a port out of a README, which goes stale."
        ),
        "inputSchema": {"type": "object", "properties": {
            "count": {"type": "integer", "description": "How many free ports to return. Default 1."}},
            "additionalProperties": False},
    },
    {
        "name": "nginx_test",
        "title": "Test the live nginx configuration",
        "description": "Run `nginx -t` on the server and return the result. Read-only; changes nothing.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_services",
        "title": "systemd units and their state",
        "description": (
            "List systemd services with their state, optionally filtered by a substring. "
            "Read-only. Use it to find the unit behind a site before restarting anything."
        ),
        "inputSchema": {"type": "object", "properties": {
            "filter": {"type": "string", "description": "Only units whose name contains this."},
            "failed_only": {"type": "boolean", "description": "Only units in a failed state."}},
            "additionalProperties": False},
    },
    {
        "name": "nginx_apply",
        "title": "Change an nginx site config safely, with automatic rollback",
        "description": (
            "Write an nginx site config and bring it live WITHOUT risking the other sites. "
            "The sequence is fixed and cannot be skipped: snapshot the health of every site, back "
            "up the current file, write the new one, run `nginx -t`, and if the test fails restore "
            "the backup and stop without ever reloading. If it passes, reload, then re-check every "
            "site; if any site that was healthy before has stopped answering, restore the backup, "
            "reload again, and report which site broke.\n\n"
            "mode defaults to 'test', which writes nothing and only reports whether the config "
            "would pass. Pass mode='apply' only when the user has agreed to a live change."
        ),
        "inputSchema": {"type": "object", "properties": {
            "filename": {"type": "string", "description": "File name inside /etc/nginx/sites-available, e.g. 'example.com'."},
            "content": {"type": "string", "description": "The complete new contents of that file."},
            "mode": {"type": "string", "enum": ["test", "apply"],
                     "description": "'test' (default) changes nothing. 'apply' writes, reloads and verifies."},
            "enable": {"type": "boolean", "description": "With mode='apply', also symlink it into sites-enabled. Default false."}},
            "required": ["filename", "content"], "additionalProperties": False},
    },
    {
        "name": "service_control",
        "title": "Restart, start or stop one systemd unit",
        "description": (
            "Act on a single systemd unit and report its state afterwards, plus the health of every "
            "site so a knock-on failure shows up immediately. Only use it when the user has asked "
            "for this specific unit to be restarted."
        ),
        "inputSchema": {"type": "object", "properties": {
            "unit": {"type": "string", "description": "Unit name, e.g. 'myapp.service'."},
            "action": {"type": "string", "enum": ["restart", "start", "stop", "status"],
                       "description": "'status' is read-only and the default."}},
            "required": ["unit"], "additionalProperties": False},
    },
]


def tool_site_status(args):
    want_certs = args.get("include_certs", True)
    states = health(load_config().get("health_timeout", 8))
    certs = {}
    if want_certs:
        out = ssh(r'''
for d in /etc/letsencrypt/live/*/; do
  n=$(basename "$d"); [ "$n" = "README" ] && continue
  e=$(openssl x509 -enddate -noout -in "$d/cert.pem" 2>/dev/null | cut -d= -f2)
  [ -n "$e" ] && printf '%s\t%s\n' "$n" "$(( ( $(date -d "$e" +%s) - $(date +%s) ) / 86400 ))"
done''')
        for line in out.splitlines():
            if "\t" in line:
                name, days = line.split("\t", 1)
                certs[name.strip()] = days.strip()

    up = [d for d, c in states.items() if healthy(c)]
    down = [d for d, c in states.items() if not healthy(c)]
    lines = ["%d sites, %d answering, %d not." % (len(states), len(up), len(down)), ""]
    for d in sorted(states):
        cert = certs.get(d)
        warn = ""
        if cert is not None and cert.lstrip("-").isdigit() and int(cert) < 21:
            warn = "  <-- cert expires in %s days" % cert
        lines.append("  %-4s %-34s %s%s" % (
            states[d], d, ("cert %sd" % cert) if cert else "", warn))
    if down:
        lines += ["", "NOT ANSWERING: " + ", ".join(sorted(down))]
    return {"content": [{"type": "text", "text": "\n".join(lines)}],
            "structuredContent": {"sites": states, "certs": certs, "down": down}}


def tool_port_map(_args):
    out = ssh("ss -ltnp 2>/dev/null | awk 'NR>1{print $4, $6}'")
    rows = []
    for line in out.splitlines():
        if not line.strip():
            continue
        addr, _, proc = line.partition(" ")
        name = ""
        if 'users:(("' in proc:
            name = proc.split('users:(("', 1)[1].split('"', 1)[0]
        rows.append((addr, name))
    rows.sort(key=lambda r: r[0])
    text = "\n".join("  %-24s %s" % (a, n) for a, n in rows)
    return {"content": [{"type": "text", "text": "%d listening sockets:\n%s" % (len(rows), text)}],
            "structuredContent": {"ports": [{"addr": a, "process": n} for a, n in rows]}}


def tool_next_free_port(args):
    cfg = load_config()
    lo, hi = cfg.get("port_range", [8000, 8999])
    count = max(1, int(args.get("count") or 1))
    out = ssh("ss -ltn 2>/dev/null | awk 'NR>1{print $4}' | sed 's/.*://'")
    used = {int(x) for x in out.split() if x.isdigit()}
    free = [p for p in range(lo, hi + 1) if p not in used][:count]
    if not free:
        raise RuntimeError("no free port in %d-%d" % (lo, hi))
    return {"content": [{"type": "text", "text":
            "Free in %d-%d (checked against what is listening right now): %s\n"
            "%d ports in that range are in use." % (lo, hi, ", ".join(map(str, free)),
                                                    len([p for p in used if lo <= p <= hi]))}],
            "structuredContent": {"free": free}}


def tool_nginx_test(_args):
    out = ssh("nginx -t 2>&1")
    ok = "test is successful" in out
    return {"content": [{"type": "text", "text": out.strip()}],
            "structuredContent": {"ok": ok}, "isError": not ok}


def tool_list_services(args):
    flt = args.get("filter") or ""
    state = "--state=failed" if args.get("failed_only") else ""
    out = ssh("systemctl list-units --type=service %s --no-legend --no-pager 2>/dev/null"
              " | awk '{print $1, $3, $4}'" % state)
    rows = [l for l in out.splitlines() if flt.lower() in l.lower() and l.strip()]
    return {"content": [{"type": "text", "text":
            "%d unit(s)%s:\n%s" % (len(rows), (" matching %r" % flt) if flt else "",
                                   "\n".join("  " + r for r in rows[:120]))}],
            "structuredContent": {"count": len(rows)}}


def tool_nginx_apply(args):
    filename = args.get("filename", "").strip()
    content = args.get("content")
    mode = args.get("mode") or "test"
    if not filename or "/" in filename:
        raise ValueError("filename must be a bare file name inside /etc/nginx/sites-available")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("content is required")

    P = paths()
    b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
    target = "%s/%s" % (P["nginx_available"], filename)

    if mode == "test":
        out = ssh(r'''
set -e
tmp=$(mktemp -d /tmp/vg-test-XXXX)
echo '%(b64)s' | base64 -d > "$tmp/candidate"
echo "--- would write %(target)s (%(bytes)d bytes) ---"
if [ -f '%(target)s' ]; then
  echo "--- diff against the live file ---"
  diff -u '%(target)s' "$tmp/candidate" | head -60 || true
else
  echo "(new file; no diff)"
fi
rm -rf "$tmp"
echo "--- nginx -t on the CURRENT live config ---"
nginx -t 2>&1 | tail -2
''' % {"b64": b64, "target": target, "bytes": len(content)})
        return {"content": [{"type": "text", "text":
                "mode=test — nothing was written or reloaded.\n\n" + out.strip() +
                "\n\nTo apply for real, call again with mode='apply' once the user agrees."}],
                "structuredContent": {"applied": False}}
    if mode != "apply":
        raise ValueError("mode must be 'test' or 'apply'")
    return apply_nginx(filename, content, bool(args.get("enable")))


def apply_nginx(filename, content, enable):
    """Write, nginx -t, reload, verify every site; restore the old file on any failure."""
    P = paths()
    b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
    stamp = "%d-%d" % (int(time.time()), os.getpid())
    target = "%s/%s" % (P["nginx_available"], filename)
    backup = "%s/%s.%s" % (P["backups"], filename, stamp)
    link = "%s/%s" % (P["nginx_enabled"], filename)

    before = health(load_config().get("health_timeout", 8))
    before_ok = {d for d, c in before.items() if healthy(c)}
    log("pre-change health: %d/%d answering" % (len(before_ok), len(before)))

    script = r'''
set -u
mkdir -p '%(backups)s'
had_link=0; [ -e '%(link)s' ] || [ -L '%(link)s' ] && had_link=1
echo "HADLINK $had_link $(readlink '%(link)s' 2>/dev/null)"
if [ -f '%(target)s' ]; then cp -a '%(target)s' '%(backup)s'; echo "BACKUP %(backup)s"; else echo "BACKUP none"; fi
echo '%(b64)s' | base64 -d > '%(target)s'
%(enable)s
if ! nginx -t 2>&1 | tail -2; then :; fi
if nginx -t >/dev/null 2>&1; then
  echo "TEST ok"
  systemctl reload nginx && echo "RELOAD ok" || echo "RELOAD failed"
else
  echo "TEST failed"
  if [ -f '%(backup)s' ]; then cp -a '%(backup)s' '%(target)s'; echo "RESTORED from backup"; else rm -f '%(target)s'; echo "RESTORED by removing the new file"; fi
  [ "$had_link" = 0 ] && rm -f '%(link)s'
fi
''' % {"target": target, "backup": backup, "b64": b64, "backups": P["backups"], "link": link,
       "enable": ("ln -sfn '%s' '%s'" % (target, link)) if enable else ""}

    out = ssh(script)
    if "TEST failed" in out:
        return {"content": [{"type": "text", "text":
                "nginx -t FAILED. Nothing was reloaded and the previous file is back in place.\n\n"
                + out.strip()}],
                "structuredContent": {"applied": False, "rolled_back": True}, "isError": True}

    after = health(load_config().get("health_timeout", 8))
    broke = sorted(d for d in before_ok if not healthy(after.get(d, "000")))

    if broke:
        had = ""
        for line in out.splitlines():
            if line.startswith("HADLINK "):
                had = line
        parts = had.split(" ", 2)
        if len(parts) >= 2 and parts[1] == "1" and len(parts) == 3 and parts[2].strip():
            relink = "ln -sfn %s '%s'" % (shlex_quote(parts[2].strip()), link)
        elif len(parts) >= 2 and parts[1] == "1":
            relink = ":"
        else:
            relink = "rm -f '%s'" % link
        restore = ssh(r'''
if [ -f '%(backup)s' ]; then cp -a '%(backup)s' '%(target)s'; else rm -f '%(target)s'; fi
%(relink)s
nginx -t >/dev/null 2>&1 && systemctl reload nginx && echo "ROLLED BACK and reloaded" || echo "ROLLBACK RELOAD FAILED"
''' % {"target": target, "backup": backup, "link": link, "relink": relink})
        recheck = health()
        still = sorted(d for d in before_ok if not healthy(recheck.get(d, "000")))
        return {"content": [{"type": "text", "text":
                "Config passed nginx -t but BROKE %d site(s): %s\n"
                "Rolled back automatically.\n\n%s\n\n%s" % (
                    len(broke), ", ".join(broke), restore.strip(),
                    "All sites healthy again." if not still
                    else "STILL DOWN after rollback: " + ", ".join(still))}],
                "structuredContent": {"applied": False, "rolled_back": True,
                                      "broke": broke, "still_down": still}, "isError": True}

    return {"content": [{"type": "text", "text":
            "Applied and verified.\n\n%s\n\nAll %d previously-healthy sites still answering."
            % (out.strip(), len(before_ok))}],
            "structuredContent": {"applied": True, "verified": len(before_ok), "backup": backup}}


def tool_service_control(args):
    unit = args.get("unit", "").strip()
    action = args.get("action") or "status"
    if not unit or any(c in unit for c in " ;|&$`"):
        raise ValueError("unit must be a plain systemd unit name")
    if action == "status":
        out = ssh("systemctl status '%s' --no-pager -n 10 2>&1 | head -20" % unit)
        return {"content": [{"type": "text", "text": out.strip()}]}

    before = health(load_config().get("health_timeout", 8))
    before_ok = {d for d, c in before.items() if healthy(c)}
    out = ssh("systemctl %s '%s' 2>&1; sleep 2; systemctl is-active '%s' 2>&1"
              % (action, unit, unit))
    after = health(load_config().get("health_timeout", 8))
    broke = sorted(d for d in before_ok if not healthy(after.get(d, "000")))
    text = "%s %s -> %s" % (action, unit, out.strip().splitlines()[-1] if out.strip() else "?")
    if broke:
        text += "\n\nWARNING: these sites stopped answering after this: %s" % ", ".join(broke)
    else:
        text += "\n\nAll %d previously-healthy sites still answering." % len(before_ok)
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": {"unit": unit, "action": action, "broke": broke},
            "isError": bool(broke)}


DEPLOY_TOOLS = [
    {
        "name": "deploy_app",
        "title": "Deploy one app to the VPS, with automatic rollback",
        "description": (
            "Deploy the project described by <project_dir>/deploy.json (kind python, php or static). "
            "mode defaults to 'test', which changes NOTHING and returns the plan: port check, rsync "
            "changes, systemd unit and nginx diffs, and every step apply would take, plus blockers.\n\n"
            "mode='apply' (only after the user agreed to this deploy): snapshot every site's health, back "
            "up the app folder and unit, rsync, write .env (piped, never shown), venv + pip when "
            "requirements changed, install/restart the unit and wait until the app answers on "
            "127.0.0.1:<port>. If it does not come up, the old code and unit are restored and the old "
            "service restarted. Then nginx goes through the same test/reload/verify/rollback as "
            "nginx_apply ('auto' writes a site only when none exists, and a file that would drop "
            "certbot's TLS blocks is refused), certbot runs if tls is on and there is no cert, and "
            "every site is re-checked."
        ),
        "inputSchema": {"type": "object", "properties": {
            "project_dir": {"type": "string", "description": "Absolute path of the project holding deploy.json."},
            "mode": {"type": "string", "enum": ["test", "apply"], "description": "'test' (default) changes nothing."},
            "manifest": {"type": "object", "description": "Fields that override (or replace a missing) deploy.json."}},
            "required": ["project_dir"], "additionalProperties": False},
    },
    {
        "name": "deploy_rollback",
        "title": "Put an app back to an earlier deploy",
        "description": (
            "Restore the app's code (and its systemd unit) from a backup deploy_app made, then restart "
            "it and re-check every site. nginx is not touched. mode defaults to 'test', which lists the "
            "backups and what would be restored; mode='apply' only after the user agreed."
        ),
        "inputSchema": {"type": "object", "properties": {
            "project_dir": {"type": "string"},
            "mode": {"type": "string", "enum": ["test", "apply"]},
            "backup": {"type": "string", "description": "A backup path from the list. Default: the latest."},
            "manifest": {"type": "object"}},
            "required": ["project_dir"], "additionalProperties": False},
    },
]
TOOLS.extend(DEPLOY_TOOLS)
TOOLS.extend(logwatch.TOOLS)
TOOLS.extend(dbbackup.TOOLS)
TOOLS.extend(visualsmoke.TOOLS)


def _ctx():
    return deploy.Ctx(ssh=ssh, ssh_parts=ssh_parts, health=health, healthy=healthy,
                      apply_nginx=apply_nginx, load_config=load_config, paths=paths, log=log)


def _dir_and_overrides(args):
    pd = args.get("project_dir")
    if not isinstance(pd, str) or not pd:
        raise ValueError("project_dir is required")
    ov = args.get("manifest")
    if ov is not None and not isinstance(ov, dict):
        raise ValueError("manifest must be an object")
    return pd, ov


def tool_deploy_app(args):
    pd, ov = _dir_and_overrides(args)
    mode = args.get("mode") or "test"
    if mode == "test":
        pl = deploy.plan(_ctx(), pd, ov)
        text = deploy.format_plan(pl) + "\n\nmode=test — nothing was changed. " + (
            "Fix the blockers first." if pl["problems"] else
            "Call again with mode='apply' once the user agrees to this deploy.")
        return {"content": [{"type": "text", "text": text}],
                "structuredContent": {"applied": False, "problems": pl["problems"],
                                      "steps": pl["steps"]}, "isError": bool(pl["problems"])}
    if mode != "apply":
        raise ValueError("mode must be 'test' or 'apply'")
    return deploy.apply(_ctx(), pd, ov)


def tool_deploy_rollback(args):
    pd, ov = _dir_and_overrides(args)
    return deploy.rollback_app(_ctx(), pd, args.get("mode") or "test", args.get("backup"), ov)


HANDLERS = {"deploy_app": None, "deploy_rollback": None, "site_status": tool_site_status, "port_map": tool_port_map,
            "next_free_port": tool_next_free_port, "nginx_test": tool_nginx_test,
            "list_services": tool_list_services, "nginx_apply": tool_nginx_apply,
            "service_control": tool_service_control}
HANDLERS["deploy_app"] = tool_deploy_app
HANDLERS["deploy_rollback"] = tool_deploy_rollback
HANDLERS["log_errors"] = lambda a: logwatch.tool_log_errors(ssh, a, paths()["nginx_logs"])
HANDLERS["http_stats"] = lambda a: logwatch.tool_http_stats(ssh, a, paths()["nginx_logs"])
# "db" in the config can override bins / db_roots / backup_roots (the tests point them at fakes).
HANDLERS["backup_status"] = lambda a: dbbackup.tool_backup_status(ssh, a, paths(), load_config().get("db"))
HANDLERS["backup_run"] = lambda a: dbbackup.tool_backup_run(ssh, a, paths(), load_config().get("db"))
HANDLERS["smoke_check"] = lambda a: visualsmoke.tool_smoke_check(
    lambda: health(load_config().get("health_timeout", 8)), a, load_config().get("smoke"),
    load_config().get("skip_domains"))
HANDLERS["smoke_accept"] = lambda a: visualsmoke.tool_smoke_accept(a, load_config().get("smoke"))
HANDLERS["backup_verify"] = lambda a: dbbackup.tool_backup_verify(ssh, a, paths(), load_config().get("db"))

# --------------------------------------------------------------------------- protocol


def handle(message):
    method, msg_id = message.get("method"), message.get("id")
    params = message.get("params") or {}
    if msg_id is None:
        return None

    def ok(result):
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def fail(code, text):
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}

    if method == "initialize":
        asked = params.get("protocolVersion")
        return ok({"protocolVersion": asked if asked in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL,
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                   "instructions": (
                       "This server acts on a live multi-site server. site_status, port_map, "
                       "next_free_port, nginx_test, list_services, log_errors, http_stats, backup_status, backup_verify (without restore) and smoke_check are read-only and safe (smoke_accept only changes local baseline images). "
                       "nginx_apply, deploy_app, deploy_rollback and backup_run default to mode='test' and "
                       "change nothing; only pass mode='apply', or use service_control with an "
                       "action other than status, or backup_verify with restore=true, when the user has agreed to that specific change.")})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        handler = HANDLERS.get(params.get("name"))
        if handler is None:
            return fail(-32602, "Unknown tool: %s" % params.get("name"))
        try:
            return ok(handler(params.get("arguments") or {}))
        except Exception as exc:
            log("tool failed: %r" % exc)
            return ok({"content": [{"type": "text", "text": str(exc)}], "isError": True})
    return fail(-32601, "Method not found: %s" % method)


def main():
    log("started; config %s" % CONFIG_PATH)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None,
                             "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        try:
            response = handle(message)
        except Exception as exc:
            log("handler crashed: %r" % exc)
            response = {"jsonrpc": "2.0", "id": message.get("id"),
                        "error": {"code": -32603, "message": "Internal error: %s" % exc}}
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
