---
name: vps-guard
description: Inspect and safely change a multi-site VPS — nginx configs, systemd services, ports, TLS certificates — without taking the other sites down. Use before picking a port for a new app, before and after any nginx change, when a site is down, when a certificate may be expiring, or when deploying. Triggers on "deploy", "nginx", "is the site up", "which port", "restart the service", "certificate expiring", "เว็บล่ม", "deploy ขึ้น VPS", "พอร์ตไหนว่าง", "nginx พัง", "ต่ออายุ cert".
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

## Needs the user's agreement first

**`nginx_apply`** defaults to `mode: "test"`, which writes nothing and only shows the diff and
whether the config would pass. Only pass `mode: "apply"` after the user has agreed to a live
change. In apply mode the server, in this order: snapshots every site's health, backs up the
file, writes the new one, runs `nginx -t`, and **if the test fails it restores the backup and
never reloads**. If it passes, it reloads, re-checks every site, and **if any site that was
healthy has stopped answering it restores the backup, reloads again, and tells you which site
broke**. Report that rollback to the user plainly — it means the config was wrong.

**`service_control`** defaults to `action: "status"`, which is read-only. `restart`, `start` and
`stop` act on production and are only for a unit the user has named.

## How to work

1. Start with `site_status`. If something is already down, say so before changing anything —
   otherwise a pre-existing failure gets blamed on your change.
2. For a new app: `next_free_port`, then write the config, then `nginx_apply` in test mode, show
   the user the diff, and only then apply.
3. After any change, `site_status` again and report the before/after.
4. Never edit nginx by hand over ssh when `nginx_apply` can do it — the hand path has no backup,
   no verification and no rollback.
5. A 401 or 403 is a site that is **up**: several of these sites sit behind basic auth. Only a
   5xx or no answer at all means broken.
