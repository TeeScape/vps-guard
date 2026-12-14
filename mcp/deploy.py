"""
vps-guard deploy: push one app to the shared VPS the way VPS-DEPLOY.md says to,
with every safety step enforced and an automatic way back.

A project describes itself in deploy.json (see SKILL.md). Two modes:

  test   (default) changes nothing: validates the manifest, checks the port,
         shows the rsync changes, the systemd unit and nginx diffs, and the
         exact steps apply would take.
  apply  snapshot every site's health -> back up the app dir and unit ->
         rsync -> .env (piped, never echoed) -> venv/deps -> unit -> restart and
         wait until the app answers on 127.0.0.1:<port> -> nginx (through the
         same test/reload/verify/rollback path as nginx_apply) -> certbot if
         asked and no cert yet -> re-check every site.
         If the app does not come up, the old code and unit are restored and
         the old service restarted.

Pure standard library; talks to the server only through the ssh/rsync the
server module hands in (see Ctx).
"""

import base64
import difflib
import hashlib
import json
import os
import posixpath
import re
import shlex
import subprocess
import time

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MEM_RE = re.compile(r"^\d+(\.\d+)?[KMGT]?$")
KINDS = ("python", "php", "static")
DEFAULT_EXCLUDES = [".git/", ".venv/", "venv/", "__pycache__/", "*.pyc", ".env", ".env.*",
                    "node_modules/", ".DS_Store", ".codex-review/", "deploy.json", ".pytest_cache/"]
MANIFEST = "deploy.json"
HEALTH_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/%-]*(\?[A-Za-z0-9._~=&%-]*)?$")


def _inside(project_dir, rel, what, must="file"):
    """Resolve rel under the project, following symlinks, and insist it stays inside."""
    real_root = os.path.realpath(project_dir)
    p = os.path.realpath(os.path.join(project_dir, rel))
    if not (p == real_root or p.startswith(real_root + os.sep)):
        raise ValueError("%s must stay inside the project (symlinks are followed): %s" % (what, rel))
    if must == "file" and not os.path.isfile(p):
        raise ValueError("%s not found: %s" % (what, rel))
    if must == "dir" and not os.path.isdir(p):
        raise ValueError("%s folder not found: %s" % (what, rel))
    return p


class Ctx(object):
    """What the deploy code needs from the server module."""

    def __init__(self, ssh, ssh_parts, health, healthy, apply_nginx, load_config, paths, log):
        self.ssh, self.ssh_parts, self.health, self.healthy = ssh, ssh_parts, health, healthy
        self.apply_nginx, self.load_config, self.paths, self.log = apply_nginx, load_config, paths, log


q = shlex.quote


# --------------------------------------------------------------------------- manifest


def load_manifest(project_dir, overrides=None):
    project_dir = os.path.abspath(os.path.expanduser(project_dir))
    path = os.path.join(project_dir, MANIFEST)
    m = {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            m = json.load(f)
        if not isinstance(m, dict):
            raise ValueError("%s must be a JSON object" % path)
    m.update(overrides or {})
    if not m:
        raise ValueError("no %s in %s (and no manifest fields passed)" % (MANIFEST, project_dir))
    return project_dir, m


def resolve(project_dir, m, cfg, P):
    """Validate the manifest and fill in every derived value. Raises ValueError."""
    r = {}
    name = m.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ValueError("name must match %s (it becomes the unit and folder name)" % NAME_RE.pattern)
    kind = m.get("kind", "python")
    if kind not in KINDS:
        raise ValueError("kind must be one of %s" % ", ".join(KINDS))
    r.update(name=name, kind=kind)

    domain = m.get("domain")
    aliases = m.get("aliases") or []
    if domain is not None and (not isinstance(domain, str) or not DOMAIN_RE.match(domain)):
        raise ValueError("domain is not a valid lowercase host name: %r" % (domain,))
    if not isinstance(aliases, list) or not all(isinstance(a, str) and DOMAIN_RE.match(a) for a in aliases):
        raise ValueError("aliases must be a list of host names")
    if kind in ("php", "static") and not domain:
        raise ValueError("kind %s needs a domain (it decides the web root)" % kind)
    r.update(domain=domain, aliases=aliases)

    src = _inside(project_dir, m.get("source") or ".", "source", must="dir")
    r["source"] = src

    if kind == "python":
        app_root = "%s/%s" % (P["apps_root"], name)
        default_dir = app_root + "/backend"
    else:
        app_root = None
        default_dir = "%s/%s" % (P["www_root"], domain)
    remote_dir = m.get("remote_dir") or default_dir
    roots = [a.rstrip("/") for a in [P["apps_root"], P["www_root"]] + list(cfg.get("deploy_roots") or [])]
    if (not isinstance(remote_dir, str) or not remote_dir.startswith("/")
            or posixpath.normpath(remote_dir) != remote_dir.rstrip("/")
            or not any(remote_dir.startswith(a + "/") for a in roots)
            or remote_dir.rstrip("/") in roots):
        raise ValueError("remote_dir must be a normalised folder strictly under %s" % " or ".join(roots))
    # rsync --delete runs on it: it must be this app's own folder, named after the app or its domain
    if not ({name, domain} & set(remote_dir.strip("/").split("/"))):
        raise ValueError("remote_dir must contain the app name (%s) or its domain as a path component" % name)
    r.update(remote_dir=remote_dir.rstrip("/"),
             app_root=app_root or remote_dir.rstrip("/"))

    ex = m.get("exclude") or []
    if not isinstance(ex, list) or not all(isinstance(x, str) and x and "\n" not in x for x in ex):
        raise ValueError("exclude must be a list of rsync patterns")
    r["exclude"] = DEFAULT_EXCLUDES + ex

    env_file = m.get("env_file")
    if env_file is not None:
        ep = _inside(project_dir, env_file, "env_file")
        r["env_file"] = ep
        if ep.startswith(src + os.sep):  # never let rsync ship it as a plain file
            rel = os.path.relpath(ep, src).replace(os.sep, "/")
            r["exclude"].append("/" + re.sub(r"([\\*?\[\]])", r"\\\1", rel))  # literal, not a glob
    else:
        r["env_file"] = None

    hp = m.get("health_path", "/")
    if not isinstance(hp, str) or not HEALTH_PATH_RE.fullmatch(hp):
        raise ValueError("health_path must be a plain URL path like /health (letters, digits, ._~/%%-, simple query)")
    r["health_path"] = hp
    r["boot_timeout"] = int(m.get("boot_timeout") or 40)

    if kind == "python":
        port = m.get("port")
        lo, hi = cfg.get("port_range", [8000, 8999])
        if not isinstance(port, int) or not lo <= port <= hi:
            raise ValueError("port must be an integer in %d-%d (use next_free_port)" % (lo, hi))
        start = m.get("start")
        if not isinstance(start, str) or not start.strip() or "\n" in start:
            raise ValueError("start is required for python apps, e.g. "
                             "\"uvicorn main:app --host 127.0.0.1 --port {port}\"")
        start = start.replace("{port}", str(port))
        first = shlex.split(start)[0]
        exec_start = start if first.startswith("/") else "%s/.venv/bin/%s" % (app_root, start)
        req = m.get("requirements", "requirements.txt")
        req_path = os.path.join(src, req) if req else None
        svc = m.get("service") or {}
        user = svc.get("user", "deploy")
        if not USER_RE.fullmatch(user) or user == "root":
            raise ValueError("service.user must be a plain non-root user name")
        r.update(port=port, start=start, exec_start=exec_start, user=user,
                 requirements=req if req_path and os.path.isfile(req_path) else None,
                 req_hash=_sha(req_path) if req_path and os.path.isfile(req_path) else None,
                 unit_name=name + ".service", service=svc)
        r["warnings"] = []
        if "0.0.0.0" in start or "--host ::" in start:
            r["warnings"].append("start binds a public address; the box convention is 127.0.0.1")
        if "--port" in start and str(port) not in start:
            r["warnings"].append("start passes a --port that is not %d" % port)
        r["unit"] = render_unit(r, svc)
    else:
        r.update(port=None, unit=None, unit_name=None, user="www-data", warnings=[])

    nginx = m.get("nginx", "auto" if domain else None)
    if nginx not in (None, "auto"):
        if not isinstance(nginx, str):
            raise ValueError("nginx must be 'auto', null, or a file path in the project")
        np_ = _inside(project_dir, nginx, "nginx file")
        with open(np_, encoding="utf-8") as f:
            r["nginx_text"] = f.read()
        r["nginx_mode"] = "file"
    elif nginx == "auto":
        if not domain:
            raise ValueError("nginx 'auto' needs a domain")
        r["nginx_text"] = render_nginx(r, m)
        r["nginx_mode"] = "auto"
    else:
        r["nginx_text"], r["nginx_mode"] = None, None
    r["tls"] = bool(m.get("tls", bool(domain)))
    if r["tls"] and not domain:
        raise ValueError("tls needs a domain")
    return r


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def render_unit(r, svc):
    lines = ["[Unit]", "Description=%s (deployed by vps-guard)" % r["name"], "After=network.target", "",
             "[Service]", "User=%s" % r["user"], "WorkingDirectory=%s" % r["remote_dir"],
             "EnvironmentFile=-%s/.env" % r["remote_dir"], "ExecStart=%s" % r["exec_start"],
             "Restart=on-failure", "RestartSec=3"]
    for key, conf, check in (("nice", "Nice", lambda v: isinstance(v, int) and -20 <= v <= 19),
                             ("cpu_weight", "CPUWeight", lambda v: isinstance(v, int) and 1 <= v <= 10000),
                             ("memory_max", "MemoryMax", lambda v: isinstance(v, str) and MEM_RE.match(v))):
        if key in svc:
            if not check(svc[key]):
                raise ValueError("service.%s has an invalid value" % key)
            lines.append("%s=%s" % (conf, svc[key]))
    env = svc.get("environment") or {}
    if not isinstance(env, dict):
        raise ValueError("service.environment must be an object")
    for k, v in sorted(env.items()):
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k) or "\n" in str(v) or '"' in str(v):
            raise ValueError("service.environment has an invalid entry: %s" % k)
        lines.append('Environment="%s=%s"' % (k, v))
    lines += ["", "[Install]", "WantedBy=multi-user.target", ""]
    return "\n".join(lines)


def render_nginx(r, m):
    names = " ".join([r["domain"]] + r["aliases"])
    acme = "    location /.well-known/acme-challenge/ { root /var/www/html; }\n"
    body = int(m.get("client_max_body_mb") or 20)
    if r["kind"] == "python":
        loc = ("    location / {\n"
               "        proxy_pass http://127.0.0.1:%d;\n"
               "        proxy_set_header Host $host;\n"
               "        proxy_set_header X-Real-IP $remote_addr;\n"
               "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
               "        proxy_set_header X-Forwarded-Proto $scheme;\n"
               "        proxy_read_timeout 120s;\n"
               "    }\n" % r["port"])
        root = ""
    elif r["kind"] == "php":
        root = "    root %s;\n    index index.php index.html;\n" % r["remote_dir"]
        loc = ("    location / { try_files $uri $uri/ /index.php?$query_string; }\n"
               "    location ~ \\.php$ {\n"
               "        include snippets/fastcgi-php.conf;\n"
               "        fastcgi_pass unix:/run/php/php8.3-fpm.sock;\n"
               "    }\n"
               "    location ~ /\\.(?!well-known) { deny all; }\n")
    else:
        fallback = "/index.html" if m.get("spa") else "=404"
        root = "    root %s;\n    index index.html;\n" % r["remote_dir"]
        loc = ("    location / { try_files $uri $uri/ %s; }\n"
               "    location ~ /\\.(?!well-known) { deny all; }\n" % fallback)
    return ("# managed by vps-guard deploy (%s) — written once; later edits on the server are kept\n"
            "server {\n    listen 80;\n    listen [::]:80;\n    server_name %s;\n"
            "    client_max_body_size %dm;\n%s%s%s}\n" % (r["name"], names, body, root, acme, loc))


# --------------------------------------------------------------------------- remote probes


def probe(ctx, r, P):
    """Read-only facts about what is on the server now."""
    script = r'''
set -u
d=%(dir)s
[ -d "$d" ] && echo "DIR yes" || echo "DIR no"
if [ -n %(unit)s ] && [ -f %(unitpath)s ]; then echo "UNIT yes"; base64 -w0 %(unitpath)s 2>/dev/null || base64 < %(unitpath)s | tr -d '\n'; echo; else echo "UNIT no"; echo; fi
if [ -n %(unit)s ]; then echo "ACTIVE $(systemctl is-active %(unit)s 2>/dev/null || true)"; else echo "ACTIVE n/a"; fi
if [ -n %(site)s ] && [ -f %(sitepath)s ]; then echo "SITE yes"; base64 -w0 %(sitepath)s 2>/dev/null || base64 < %(sitepath)s | tr -d '\n'; echo; else echo "SITE no"; echo; fi
if [ -n %(site)s ] && { [ -e %(linkpath)s ] || [ -L %(linkpath)s ]; }; then echo "LINK yes"; else echo "LINK no"; fi
if [ -n %(site)s ] && [ -d %(cert)s ]; then echo "CERT yes"; else echo "CERT no"; fi
if [ -n %(port)s ]; then
  l=$(ss -ltnpH 2>/dev/null | awk -v p=":%(portraw)s" '$4 ~ p"$" {print $6; exit}')
  echo "PORT $l"
  echo "OWNER $(%(ownerfn)s)"
else echo "PORT"; echo "OWNER no"; fi
echo "REQ $(cat %(reqhash)s 2>/dev/null || true)"
echo "VENV $([ -x %(venv)s ] && echo yes || echo no)"
''' % {"dir": q(r["remote_dir"]), "unit": q(r["unit_name"] or ""),
       "unitpath": q("%s/%s" % (P["systemd_dir"], r["unit_name"] or "-")),
       "site": q(r["domain"] or ""), "sitepath": q("%s/%s" % (P["nginx_available"], r["domain"] or "-")),
       "linkpath": q("%s/%s" % (P["nginx_enabled"], r["domain"] or "-")),
       "cert": q("%s/%s" % (P["letsencrypt_live"], r["domain"] or "-")),
       "port": q(str(r["port"] or "")), "portraw": r["port"] or 0,
       "ownerfn": owner_check_sh(r),
       "reqhash": q("%s/.venv/.vg-requirements.sha256" % r["app_root"]),
       "venv": q("%s/.venv/bin/python" % r["app_root"])}
    out = ctx.ssh(script).splitlines()
    f = {}
    i = 0
    while i < len(out):
        line = out[i]
        key, _, val = line.partition(" ")
        if key in ("UNIT", "SITE"):
            f[key.lower()] = val == "yes"
            blob = out[i + 1] if i + 1 < len(out) else ""
            f[key.lower() + "_text"] = base64.b64decode(blob).decode("utf-8", "replace") if val == "yes" and blob else None
            i += 2
            continue
        f[key.lower()] = val.strip()
        i += 1
    f["dir"] = f.get("dir") == "yes"
    f["link"] = f.get("link") == "yes"
    f["cert"] = f.get("cert") == "yes"
    f["venv"] = f.get("venv") == "yes"
    return f


def owner_check_sh(r):
    """Shell snippet printing yes when the listener on r's port is r's unit (MainPID or its child)."""
    if not r.get("port"):
        return "echo no"
    # every pid listening on the port (v4 and v6) must sit in the unit's cgroup; where /proc has no
    # cgroup file (the test fakes) fall back to "is the unit's MainPID"
    return ("ok=no; mp=$(systemctl show -p MainPID --value %(u)s 2>/dev/null); "
            "for lp in $(ss -ltnpH 2>/dev/null | awk -v p=':%(p)d' '$4 ~ p\"$\" {print $6}' "
            "| grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do "
            "if [ -r /proc/$lp/cgroup ]; then grep -q '/%(raw)s$' /proc/$lp/cgroup && ok=yes || { ok=no; break; }; "
            "elif [ \"$lp\" = \"$mp\" ] && [ \"$mp\" != 0 ]; then ok=yes; else ok=no; break; fi; done; echo $ok"
            % {"u": q(r["unit_name"]), "p": r["port"], "raw": re.escape(r["unit_name"])})


def port_problem(r, f):
    """None if the port is usable: free, or held by this app's own running unit."""
    if r["kind"] != "python":
        return None
    holder = f.get("port") or ""
    if not holder:
        return None
    if f.get("owner") == "yes":
        return None  # a redeploy: our own running service holds it
    return "port %d is already used by %s (not by %s)" % (r["port"], holder, r["unit_name"])


def rsync_cmd(ctx, r, dry):
    base, dest = ctx.ssh_parts()
    cmd = ["rsync", "-az", "--delete", "--itemize-changes"]
    if dry:
        cmd.append("--dry-run")
    for x in r["exclude"]:
        cmd += ["--exclude", x]
    cmd += ["-e", " ".join(q(a) for a in base), r["source"] + "/", "%s:%s/" % (dest, r["remote_dir"])]
    return cmd


def run_rsync(ctx, r, dry, timeout=900):
    try:
        p = subprocess.run(rsync_cmd(ctx, r, dry), stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError("rsync timed out after %ss" % timeout)
    if p.returncode != 0:
        if dry and "No such file or directory" in (p.stderr or ""):
            return None  # remote dir does not exist yet: everything is new
        raise RuntimeError("rsync failed (exit %s): %s" % (p.returncode, (p.stderr or "").strip()[-800:]))
    return [l for l in p.stdout.splitlines() if l.strip() and not l.startswith("sending ")]


def _diff(old, new, name):
    if old == new:
        return "(unchanged)"
    return "".join(difflib.unified_diff((old or "").splitlines(True), (new or "").splitlines(True),
                                        "live/" + name, "new/" + name)) or "(unchanged)"


def nginx_decision(r, f, m):
    """What to do with nginx: (action, reason). Never clobbers certbot's TLS blocks."""
    if not r["nginx_mode"]:
        return "skip", "no nginx in the manifest"
    if r["nginx_mode"] == "auto":
        if f.get("site"):
            return "keep", "site file exists; 'auto' only writes a new site (edits on the server are kept)"
        return "write", "new site from the built-in %s template" % r["kind"]
    live = f.get("site_text")
    if live == r["nginx_text"]:
        return ("keep" if f.get("link") else "enable"), "identical to the live file"
    new = r["nginx_text"]
    keeps_tls = "ssl_certificate " in new and "listen 443" in new
    if live and "managed by Certbot" in live and not keeps_tls and not m.get("nginx_overwrite_certbot"):
        return "refuse", ("the live file has certbot's TLS blocks and the new one has no listen 443 + "
                          "ssl_certificate; writing it would "
                          "drop HTTPS. Copy the live file into the project and edit that, or set "
                          "nginx_overwrite_certbot: true")
    return "write", "differs from the live file"


# --------------------------------------------------------------------------- plan


def plan(ctx, project_dir, overrides=None):
    cfg = ctx.load_config()
    P = ctx.paths(cfg)
    project_dir, m = load_manifest(project_dir, overrides)
    r = resolve(project_dir, m, cfg, P)
    f = probe(ctx, r, P)
    changes = run_rsync(ctx, r, dry=True)
    problems = []
    pp = port_problem(r, f)
    if pp:
        problems.append(pp)
    ng, ng_reason = nginx_decision(r, f, m)
    if ng == "refuse":
        problems.append("nginx: " + ng_reason)
    ud, ud_reason = unit_decision(r, f, m)
    if ud == "refuse":
        problems.append("systemd: " + ud_reason)
    dels = [c for c in (changes or []) if c.startswith("*deleting")]
    limit = int(m.get("max_deletes", cfg.get("max_deletes", 10)))
    if len(dels) > limit and not m.get("allow_mass_delete"):
        problems.append("rsync would delete %d file(s) on the server (limit %d). If the source folder is right, "
                        "set allow_mass_delete: true (or raise max_deletes); otherwise fix source/exclude"
                        % (len(dels), limit))
    if r["tls"] and not f.get("cert") and not cfg.get("certbot_email"):
        problems.append("tls is on and there is no certificate yet, but the config has no certbot_email")

    steps = ["snapshot the health of every site"]
    if f.get("dir"):
        steps.append("back up %s (full copy) and the current unit" % r["remote_dir"])
    steps.append("rsync %s -> %s (%s)" % (os.path.relpath(r["source"], project_dir) or ".", r["remote_dir"],
                                          "%d change(s)" % len(changes) if changes is not None else "new folder"))
    if r["env_file"]:
        steps.append("write %s/.env from %s (mode 600, piped over ssh, never printed)"
                     % (r["remote_dir"], os.path.relpath(r["env_file"], project_dir)))
    if r["kind"] == "python":
        if not f.get("venv"):
            steps.append("create %s/.venv" % r["app_root"])
        if r["requirements"] and f.get("req") != r["req_hash"]:
            steps.append("pip install -r %s (requirements changed)" % r["requirements"])
        steps.append("chown -R %s %s" % (r["user"], r["app_root"]))
        steps.append({"write": "update" if f.get("unit") else "install", "keep": "keep"}.get(ud, ud)
                     + " %s, restart it, wait up to %ss for "
                     "http://127.0.0.1:%d%s" % (r["unit_name"], r["boot_timeout"], r["port"], r["health_path"]))
        steps.append("if it does not come up: restore the old code + unit and restart the old service")
    else:
        steps.append("chown -R www-data %s" % r["remote_dir"])
    if ng in ("write", "enable"):
        steps.append("nginx: %s %s (nginx -t, reload, verify every site, roll back on failure)"
                     % (ng, r["domain"]))
    if r["tls"] and not f.get("cert"):
        steps.append("certbot --nginx for %s" % ", ".join([r["domain"]] + r["aliases"]))
    steps.append("re-check every site and %s" % (r["domain"] or "the app"))

    return {"resolved": r, "facts": f, "rsync": changes, "problems": problems, "steps": steps,
            "nginx": (ng, ng_reason), "unit": (ud, ud_reason), "manifest": m, "project_dir": project_dir}


def unit_decision(r, f, m):
    """write / keep / refuse. A unit someone tuned by hand is never overwritten silently."""
    if r["kind"] != "python":
        return "skip", "not a service"
    mode = m.get("unit")
    if mode not in (None, "keep", "replace"):
        raise ValueError("unit must be 'keep' or 'replace' when given")
    if not f.get("unit"):
        if mode == "keep":
            raise ValueError("unit: keep, but %s does not exist yet" % r["unit_name"])
        return "write", "new unit"
    if mode == "keep":
        return "keep", "unit: keep — the live unit is left as is, only restarted"
    if f.get("unit_text") == r["unit"]:
        return "keep", "identical to the live unit"
    if "(deployed by vps-guard)" not in (f.get("unit_text") or "") and mode != "replace":
        return "refuse", ("the live %s was not written by vps-guard (hand-tuned?). Set unit: \"keep\" to deploy "
                          "code and only restart it, or unit: \"replace\" to overwrite it with the generated one"
                          % r["unit_name"])
    return "write", "differs from the live unit"


def format_plan(pl):
    r, f = pl["resolved"], pl["facts"]
    out = ["Deploy plan for %s (%s) -> %s" % (r["name"], r["kind"], r["remote_dir"])]
    if r["domain"]:
        out.append("domain: %s%s · tls: %s (cert %s)" % (
            r["domain"], (" + " + ", ".join(r["aliases"])) if r["aliases"] else "",
            "on" if r["tls"] else "off", "present" if f.get("cert") else "missing"))
    if r["kind"] == "python":
        out.append("port %d: %s" % (r["port"], f.get("port") or "free"))
    out.append("")
    out.append("Steps apply would take:")
    out += ["  %d. %s" % (i, s) for i, s in enumerate(pl["steps"], 1)]
    if pl["problems"]:
        out += ["", "BLOCKERS (apply will refuse):"] + ["  - " + p for p in pl["problems"]]
    if r["warnings"]:
        out += ["", "Warnings:"] + ["  - " + w for w in r["warnings"]]
    ch = pl["rsync"]
    out += ["", "rsync: " + ("remote folder does not exist yet; everything is new" if ch is None else
                             "%d change(s)" % len(ch))]
    if ch:
        out += ["  " + c for c in ch[:40]] + (["  … %d more" % (len(ch) - 40)] if len(ch) > 40 else [])
    if r["unit"]:
        ud, why = pl["unit"]
        out += ["", "systemd unit: %s — %s" % (ud, why)]
        if ud in ("write", "refuse"):
            out.append(_diff(f.get("unit_text"), r["unit"], r["unit_name"]))
    ng, why = pl["nginx"]
    out += ["", "nginx: %s — %s" % (ng, why)]
    if ng == "write":
        out.append(_diff(f.get("site_text"), r["nginx_text"], r["domain"]))
    return "\n".join(out)


# --------------------------------------------------------------------------- apply


def _env_values(raw):
    """Values from a .env file, for redacting them out of anything we return."""
    vals = []
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        v = line.split("=", 1)[1].strip().strip('"').strip("'")
        if len(v) >= 6:
            vals.append(v)
    return sorted(set(vals), key=len, reverse=True)


def _journal(ctx, unit):
    try:
        return ctx.ssh("journalctl -u %s -n 30 --no-pager 2>&1 | tail -30" % q(unit), timeout=30)
    except Exception as e:
        return "(could not read journal: %s)" % e


def apply(ctx, project_dir, overrides=None):
    pl = plan(ctx, project_dir, overrides)
    if pl["problems"]:
        raise RuntimeError("refusing to deploy:\n  - " + "\n  - ".join(pl["problems"]))
    cfg = ctx.load_config()
    P = ctx.paths(cfg)
    r, f, m = pl["resolved"], pl["facts"], pl["manifest"]
    log = []
    hto = cfg.get("health_timeout", 8)

    before = ctx.health(hto)
    before_ok = {d for d, c in before.items() if ctx.healthy(c)}
    log.append("health before: %d/%d sites answering" % (len(before_ok), len(before)))

    env_b64 = None
    if r["env_file"]:  # read local inputs before anything on the server changes
        with open(r["env_file"], "rb") as fh:
            env_raw = fh.read()
        env_b64 = base64.b64encode(env_raw).decode("ascii")
        secrets_ = _env_values(env_raw)
    else:
        secrets_ = []

    def redact(text):
        for v in secrets_:
            text = text.replace(v, "***")
        return text

    stamp = time.strftime("%Y%m%d-%H%M%S")
    bdir = "%s/apps/%s.%s" % (P["backups"], r["name"], stamp)
    out = ctx.ssh(r'''
set -eu
new=no; [ -e %(dir)s ] || new=yes
mkdir -p %(dir)s
# checked after mkdir so a symlinked ancestor is caught too
if [ "$(cd %(dir)s && pwd -P)" != %(dir)s ]; then [ $new = yes ] && rmdir %(dir)s 2>/dev/null; echo "SYMLINKED remote_dir"; exit 0; fi
mkdir -p %(bdir)s
echo $new > %(bdir)s/new
printf '%%s\n' %(dir)s > %(bdir)s/dir
printf '%%s\n' %(unit)s > %(bdir)s/unitname
# a full copy, not hard links: the running app may write files in place
if [ $new = no ]; then cp -a %(dir)s %(bdir)s/code; echo "CODE saved"; fi
if [ -n %(unit)s ] && [ -f %(unitpath)s ]; then cp -a %(unitpath)s %(bdir)s/unit; echo "UNIT saved"; fi
echo BACKUP_OK
''' % {"bdir": q(bdir), "dir": q(r["remote_dir"]), "unit": q(r["unit_name"] or ""),
       "unitpath": q("%s/%s" % (P["systemd_dir"], r["unit_name"] or "-"))})
    if "SYMLINKED" in out:
        raise RuntimeError("refusing: %s resolves through a symlink on the server" % r["remote_dir"])
    if "BACKUP_OK" not in out:
        raise RuntimeError("backup step failed, nothing deployed:\n" + out[-800:])
    log.append("backup: %s" % bdir)

    def rollback(reason):
        script = r'''
set -u
fail=0
if [ -d %(bdir)s/code ]; then
  if rsync -a --delete %(bdir)s/code/ %(dir)s/; then echo "code restored"; else echo "CODE RESTORE FAILED"; fail=1; fi
elif [ "$(cat %(bdir)s/new 2>/dev/null)" = yes ]; then
  # first deploy: the folder did not exist before, so remove what this deploy put there
  rm -rf %(dir)s && echo "new folder removed" || { echo "NEW FOLDER NOT REMOVED"; fail=1; }
fi
if [ -n %(unit)s ]; then
  if [ -f %(bdir)s/unit ]; then
    if cp -a %(bdir)s/unit %(unitpath)s; then echo "unit restored"; else echo "UNIT RESTORE FAILED"; fail=1; fi
  else systemctl stop %(unit)s 2>/dev/null; systemctl disable %(unit)s 2>/dev/null; rm -f %(unitpath)s; echo "new unit removed"; fi
  systemctl daemon-reload || fail=1
  if [ -f %(unitpath)s ] && [ %(wasactive)s = active ]; then
    systemctl restart %(unit)s; sleep 2; st=$(systemctl is-active %(unit)s); echo "old service: $st"
    [ "$st" = active ] || fail=1
  fi
fi
[ $fail = 0 ] && echo RESTORE_OK || echo RESTORE_INCOMPLETE
''' % {"bdir": q(bdir), "dir": q(r["remote_dir"]), "unit": q(r["unit_name"] or ""),
           "unitpath": q("%s/%s" % (P["systemd_dir"], r["unit_name"] or "-")),
           "wasactive": q(f.get("active") or "")}
        try:
            rb = ctx.ssh(script, timeout=180)
        except Exception as e:
            rb = "ROLLBACK FAILED: %s" % e
        done = "RESTORE_OK" in rb
        head = ("DEPLOY FAILED and was rolled back" if done else
                "DEPLOY FAILED and the ROLLBACK DID NOT COMPLETE — the server needs a look (backup %s)" % bdir)
        return {"content": [{"type": "text", "text":
                "%s: %s\n\n%s\n\nRollback:\n%s" % (head, reason, "\n".join(log), redact(rb.strip()))}],
                "structuredContent": {"deployed": False, "rolled_back": done, "reason": reason,
                                      "backup": bdir}, "isError": True}

    try:
        changes = run_rsync(ctx, r, dry=False)
    except Exception as e:
        return rollback("rsync failed: %s" % e)
    log.append("rsync: %d change(s)" % len(changes or []))

    owner = r["user"]
    parts = ["set -eu"]
    if env_b64:
        dest = r["remote_dir"] + "/.env"
        # mktemp creates a brand-new file (no following a planted symlink); mv replaces .env itself
        parts.append("t=$(umask 077; mktemp %s) && printf %%s %s | base64 -d > \"$t\" && chmod 600 \"$t\" "
                     "&& chown %s:%s \"$t\" && { [ ! -L %s ] || rm -f %s; } && mv -f \"$t\" %s" % (
                         q(r["remote_dir"] + "/.env.vg-XXXXXX"), q(env_b64), q(owner), q(owner),
                         q(dest), q(dest), q(dest)))
    if r["kind"] == "python":
        venv = r["app_root"] + "/.venv"
        parts.append("chown -R %s:%s %s" % (q(owner), q(owner), q(r["app_root"])))
        # venv + pip run as the service user, never as root: the venv is writable by the app
        as_user = "runuser -u %s --" % q(owner)
        parts.append("[ -x %s/bin/python ] || %s python3 -m venv %s" % (q(venv), as_user, q(venv)))
        if r["requirements"] and f.get("req") != r["req_hash"]:
            parts.append("%s %s/bin/pip install -q -r %s" % (
                as_user, q(venv), q(r["remote_dir"] + "/" + r["requirements"])))
            parts.append("echo %s > %s/.vg-requirements.sha256" % (q(r["req_hash"]), q(venv)))
    else:
        parts.append("chown -R www-data:www-data %s" % q(r["remote_dir"]))
    parts.append("echo PREP_OK")
    try:
        out = ctx.ssh("\n".join(parts) + "\n", timeout=1200)
    except Exception as e:
        return rollback("prepare step failed: %s" % redact(str(e)))
    if "PREP_OK" not in out:
        return rollback("prepare step failed:\n%s" % redact(out[-1500:]))
    log.append("env/venv/deps/ownership: ok")

    if r["kind"] == "python":
        unit_b64 = base64.b64encode(r["unit"].encode()).decode()
        unitpath = "%s/%s" % (P["systemd_dir"], r["unit_name"])
        try:
            out = ctx.ssh(r'''
set -u
if [ %(write)s = yes ]; then printf %%s %(b64)s | base64 -d > %(path)s.tmp && mv %(path)s.tmp %(path)s; fi
systemctl daemon-reload
systemctl enable %(unit)s >/dev/null 2>&1 || true
systemctl restart %(unit)s
t0=$(date +%%s)
while :; do
  if ! systemctl is-active --quiet %(unit)s; then echo "DIED"; exit 0; fi
  code=$(curl -s -o /dev/null -m 3 -w '%%{http_code}' %(url)s 2>/dev/null || true)
  case "$code" in 000|"") ;; 5*) ;; *)
    # the answer must come from OUR unit, not a neighbour already on that port
    if [ "$(%(owner)s)" = yes ]; then echo "UP $code after $(( $(date +%%s) - t0 ))s"; exit 0; fi
    echo "FOREIGN listener answered on the port"; exit 0;; esac
  if [ $(( $(date +%%s) - t0 )) -ge %(bt)d ]; then echo "TIMEOUT last=$code"; exit 0; fi
  sleep 1
done
''' % {"b64": q(unit_b64), "path": q(unitpath), "unit": q(r["unit_name"]),
               "write": "yes" if pl["unit"][0] == "write" else "no",
               "url": q("http://127.0.0.1:%d%s" % (r["port"], r["health_path"])),
               "owner": owner_check_sh(r), "bt": r["boot_timeout"]}, timeout=r["boot_timeout"] + 60)
        except Exception as e:
            return rollback("starting %s failed: %s" % (r["unit_name"], e))
        if "UP " not in out:
            return rollback("%s did not come up (%s)\n\nlast log lines:\n%s" % (
                r["unit_name"], out.strip().splitlines()[-1] if out.strip() else "?",
                redact(_journal(ctx, r["unit_name"]))))
        log.append("%s: %s" % (r["unit_name"], out.strip().splitlines()[-1]))

    notes = []
    ng, ng_reason = pl["nginx"]
    if ng in ("write", "enable"):
        res = ctx.apply_nginx(r["domain"], r["nginx_text"] if ng == "write" else f.get("site_text"), True)
        txt = res["content"][0]["text"]
        if res.get("isError"):
            notes.append("NGINX NOT APPLIED (rolled back on its own, the app itself is deployed):\n" + txt)
        else:
            log.append("nginx: %s applied and verified" % r["domain"])
    else:
        log.append("nginx: %s (%s)" % (ng, ng_reason))

    if r["tls"] and not f.get("cert") and not any(n.startswith("NGINX NOT") for n in notes):
        names = [r["domain"]] + r["aliases"]
        out = ctx.ssh(r'''
if certbot --nginx %(ds)s --non-interactive --agree-tos -m %(mail)s --redirect >/tmp/vg-certbot.log 2>&1; then
  nginx -t >/dev/null 2>&1 && systemctl reload nginx && echo "TLS ok"
else echo "TLS failed"; tail -15 /tmp/vg-certbot.log; fi
''' % {"ds": " ".join("-d " + q(d) for d in names), "mail": q(cfg["certbot_email"])}, timeout=300)
        if "TLS ok" in out:
            log.append("tls: certificate issued for %s" % ", ".join(names))
        else:
            notes.append("CERTBOT FAILED (site works over HTTP; check DNS points here, then deploy again):\n"
                         + out.strip()[-1200:])

    after = ctx.health(hto)
    broke = sorted(d for d in before_ok if not ctx.healthy(after.get(d, "000")))
    own = after.get(r["domain"]) if r["domain"] else None
    if broke:
        notes.append("WARNING: these sites answered before and do not now: %s" % ", ".join(broke))
    log.append("health after: %d/%d answering%s" % (
        len([c for c in after.values() if ctx.healthy(c)]), len(after),
        ("; %s -> %s" % (r["domain"], own)) if own else ""))
    ok = not broke and not notes
    text = ("Deployed %s.\n\n" % r["name"] if ok else "Deployed %s with problems.\n\n" % r["name"]) + \
        "\n".join(log) + ("\n\n" + "\n\n".join(notes) if notes else "") + \
        "\n\nUndo with deploy_rollback (backup %s)." % bdir
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": {"deployed": True, "clean": ok, "backup": bdir, "broke": broke,
                                  "domain_status": own}, "isError": bool(broke)}


# --------------------------------------------------------------------------- rollback


def list_backups(ctx, name):
    if not NAME_RE.match(name or ""):
        raise ValueError("invalid app name")
    P = ctx.paths(ctx.load_config())
    out = ctx.ssh("ls -1d %s/apps/%s.* 2>/dev/null | sort" % (q(P["backups"]), name))  # name validated above
    pre = "%s/apps/%s." % (P["backups"], name)
    return [l.strip() for l in out.splitlines() if l.strip().startswith(pre)
            and re.match(r"^\d{8}-\d{6}$", l.strip()[len(pre):])]


def rollback_app(ctx, project_dir, mode, backup=None, overrides=None):
    cfg = ctx.load_config()
    P = ctx.paths(cfg)
    project_dir, m = load_manifest(project_dir, overrides)
    r = resolve(project_dir, m, cfg, P)
    backups = list_backups(ctx, r["name"])
    if not backups:
        raise ValueError("no backups for %s" % r["name"])
    if backup:
        if backup not in backups:
            raise ValueError("unknown backup %r; have:\n%s" % (backup, "\n".join(backups)))
        target = backup
    else:
        target = backups[-1]
    meta = ctx.ssh("cat %s/dir 2>/dev/null; echo; cat %s/unitname 2>/dev/null" % (q(target), q(target))).split("\n")
    rec_dir = meta[0].strip() if meta else ""
    rec_unit = meta[2].strip() if len(meta) > 2 else ""
    if not rec_dir:
        raise ValueError("backup %s has no record of where it came from; refusing to guess" % target)
    if rec_dir != r["remote_dir"]:
        raise ValueError("backup %s was taken of %s, but the manifest now deploys to %s; refusing to restore "
                         "it somewhere else" % (target, rec_dir, r["remote_dir"]))
    if rec_unit and rec_unit != (r["unit_name"] or ""):
        raise ValueError("backup %s belongs to unit %s, not %s" % (target, rec_unit, r["unit_name"]))
    if mode != "apply":
        return {"content": [{"type": "text", "text":
                "mode=test — would restore %s from:\n  %s\n(code%s; nginx is not touched)\n\nAll backups:\n%s\n\n"
                "Call again with mode='apply' once the user agrees." % (
                    r["remote_dir"], target, " + unit, then restart" if r["unit_name"] else "",
                    "\n".join("  " + b for b in backups))}],
                "structuredContent": {"applied": False, "backup": target}}
    cfg_h = cfg.get("health_timeout", 8)
    before = ctx.health(cfg_h)
    out = ctx.ssh(r'''
set -u
[ -d %(b)s/code ] || { echo "NO CODE IN BACKUP"; exit 0; }
fail=0
rsync -a --delete %(b)s/code/ %(dir)s/ && echo "code restored" || { echo "CODE RESTORE FAILED"; fail=1; }
if [ -n %(unit)s ] && [ -f %(b)s/unit ]; then
  cp -a %(b)s/unit %(unitpath)s && echo "unit restored" || { echo "UNIT RESTORE FAILED"; fail=1; }
  systemctl daemon-reload
fi
if [ -n %(unit)s ]; then
  systemctl restart %(unit)s; sleep 3; st=$(systemctl is-active %(unit)s); echo "service: $st"
  [ "$st" = active ] || fail=1
fi
[ $fail = 0 ] && echo RESTORE_OK || echo RESTORE_INCOMPLETE
''' % {"b": q(target), "dir": q(r["remote_dir"]), "unit": q(r["unit_name"] or ""),
       "unitpath": q("%s/%s" % (P["systemd_dir"], r["unit_name"] or "-"))})
    after = ctx.health(cfg_h)
    broke = sorted(d for d, c in before.items() if ctx.healthy(c) and not ctx.healthy(after.get(d, "000")))
    bad = "RESTORE_OK" not in out
    text = "Rolled %s back to %s\n%s%s" % (r["name"], target, out.strip(),
                                         ("\n\nWARNING: stopped answering: " + ", ".join(broke)) if broke else "")
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": {"applied": not bad, "backup": target, "broke": broke},
            "isError": bad or bool(broke)}
