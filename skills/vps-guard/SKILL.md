---
name: vps-guard
description: Inspect and safely change a multi-site VPS — nginx configs, systemd services, ports, TLS certificates — without taking the other sites down. Use before picking a port for a new app, before and after any nginx change, when a site is down, when a certificate may be expiring, or when deploying. Triggers on "deploy", "nginx", "is the site up", "which port", "restart the service", "certificate expiring", "เว็บล่ม", "deploy ขึ้น VPS", "deploy แอป", "rollback", "พอร์ตไหนว่าง", "nginx พัง", "ต่ออายุ cert", "error log", "why is it 502", "ดู log", "ทำไม 502", "แอปล่มบ่อย", "backup", "database backup", "สำรองฐานข้อมูล", "แบ็กอัพ DB", "กู้คืนได้ไหม".
---

# VPS Guard

One box, many sites. A single bad nginx line takes all of them down at once, so this server makes
the dangerous steps impossible to skip rather than merely documented.

## Safe to call any time (read-only)

| tool | use it |
|---|---|
| `site_status` | every server_name with its HTTP code and cert expiry. Run it before and after any change |
| `port_map` | every listening port and the process holding it |
| `next_free_port` | a port that is genuinely free **right now** — never take one from a README |
| `nginx_test` | `nginx -t` on the live config |
| `list_services` | systemd units; `failed_only` to find what is broken |
| `log_errors` | what went wrong lately (`since` 30m…7d, optional `units`): tracebacks grouped by exception + the app's own frame, ERROR lines, services crashing/restarting, kernel OOM kills, nginx upstream failures per site. Bot probes nginx blocked and missing static files are summarised apart |
| `backup_status` | every MariaDB / PostgreSQL database and SQLite file, matched to its newest backup anywhere on the box (by dump content, not file name): no backup, broken (cut-off dump), stale, ok; plus free disk |
| `backup_verify` (restore off) | decompress/render each backup file fully, end-of-dump marker, table count; SQLite: integrity_check |
| `smoke_check` | screenshot every site with local headless Chrome and compare with its baseline: SAME / CHANGED (with diff image — Read it) / BLANK / FAILED / NEW. Run after a deploy or nginx change. A first screenshot becomes the baseline |
| `smoke_accept` | after the user confirms a CHANGED page is intended: make that run the new baseline for those sites (local files only) |
| `http_stats` | traffic from the access logs: 5xx rate and 5xx by path, 4xx that are not bot probes, slow requests (if `$request_time` is logged), peak per minute, probing IPs |

## Needs the user's agreement first

**`nginx_apply`** defaults to `mode: "test"`, which writes nothing and only shows the diff and
whether the config would pass. Only pass `mode: "apply"` after the user has agreed to a live
change. In apply mode the server, in this order: snapshots every site's health, backs up the
file, writes the new one, runs `nginx -t`, and **if the test fails it restores the backup and
never reloads**. If it passes, it reloads, re-checks every site, and **if any site that was
healthy has stopped answering it restores the backup, reloads again, and tells you which site
broke**. Report that rollback to the user plainly — it means the config was wrong.

**`backup_run`** defaults to `mode: "test"` (plan + disk check, writes nothing). `mode: "apply"` writes
dumps into `/var/backups/vps-guard/db/<run>/` — only after the user agreed. The disk is the limit: it
refuses below the reserve, skips databases over `max_size_mb` unless named, and prunes only its own runs.

**`backup_verify` with `restore: true`** creates a scratch database + scratch user/role on the live
database server, loads the dump as that user, counts tables, drops both. Ask first; say it is a
write to the database server even though nothing else is touched.

**`service_control`** defaults to `action: "status"`, which is read-only. `restart`, `start` and
`stop` act on production and are only for a unit the user has named.

## Deploying an app: `deploy_app` / `deploy_rollback`

The project describes itself in `deploy.json` at its root:

```json
{
  "name": "myapp",                       // unit + folder name, [a-z0-9-]
  "kind": "python",                      // python | php | static
  "source": "backend",                   // local folder to upload (default ".")
  "port": 8420,                          // python only — take it from next_free_port
  "start": "uvicorn main:app --host 127.0.0.1 --port {port}",
  "domain": "myapp.example.com", "aliases": ["www.myapp.example.com"],
  "env_file": ".env",                    // piped to <remote_dir>/.env, mode 600, never shown
  "health_path": "/health",              // must answer non-5xx on 127.0.0.1:<port>
  "exclude": ["data/", "uploads/"],      // also protects those folders on the server from --delete
  "nginx": "auto",                       // auto | null | "path/in/project.nginx"
  "tls": true,                           // certbot when there is no cert yet (needs certbot_email in config)
  "service": {"user": "deploy", "nice": 10, "cpu_weight": 40, "memory_max": "2G"}
}
```

Defaults follow the box: python → `/home/deploy/<name>/backend` + `.venv` beside it; php/static →
`/var/www/<domain>`. `remote_dir` overrides, but must contain the app name or domain.

1. `deploy_app` with no mode = **plan only, changes nothing**: rsync changes, unit + nginx diffs,
   steps, and BLOCKERS. Show the user the plan.
2. Blockers you will meet, and what they mean:
   - port in use by something that is not this app's unit → pick another with `next_free_port`
   - the live unit was not written by vps-guard → `"unit": "keep"` (deploy code, only restart) or
     `"unit": "replace"`; never replace a hand-tuned unit without asking
   - rsync would delete more than 10 files → the source folder is probably wrong; only set
     `"allow_mass_delete": true` when the user confirms
   - nginx file would drop certbot's TLS blocks → copy the live file into the project and edit that
3. `mode: "apply"` only after the user agreed to **this** deploy. If the app does not come up, the
   old code + unit are restored automatically; report that plainly with the log lines.
4. `deploy_rollback` (plan first, then `mode: "apply"`) puts the code + unit back to an earlier
   backup. It does not touch nginx.

Not covered: node/pm2 apps, and apps mounted under another site's path (e.g. `/advisory/api/`) —
for those set `"nginx": null` and change the parent site with `nginx_apply`.

## How to work

1. Start with `site_status`. If something is already down, say so before changing anything —
   otherwise a pre-existing failure gets blamed on your change.
2. For a new app: `next_free_port`, write `deploy.json`, run `deploy_app` (plan), show the user the
   plan, and only then apply.
3. After any change, `site_status` again and report the before/after; after a deploy also `smoke_check`
   and look at every diff image before calling it done.
4. Never edit nginx by hand over ssh when `nginx_apply` can do it — the hand path has no backup,
   no verification and no rollback.
5. When a site is down or slow: `site_status`, then `log_errors` (since a little before it started), then
   `http_stats`. Lead with crashes/restarts, then the most frequent error group and the file:line it
   points at. Read the code there before suggesting a fix; do not restart a crash-looping service as a fix.
6. A 401 or 403 is a site that is **up**: several of these sites sit behind basic auth. Only a
   5xx or no answer at all means broken.
