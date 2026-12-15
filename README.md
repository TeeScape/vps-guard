# VPS Guard

An MCP server for a box that hosts many sites, where one bad nginx line takes **all** of them
down at once. It makes the dangerous steps impossible to skip instead of merely documented.

## The one thing it does that a runbook cannot

`nginx -t` passing does not mean the sites still work. So `nginx_apply`:

1. snapshots the HTTP status of every `server_name` on the box
2. backs up the file, writes the new one
3. runs `nginx -t` — **if it fails, restores the backup and never reloads**
4. reloads, then re-checks every site
5. **if any site that was healthy has stopped answering, restores the backup, reloads again, and
   reports which site broke**

It defaults to `mode: "test"`, which writes nothing and just shows the diff.

## Deploy an app with a way back

`deploy_app` deploys a python, php or static project described by its `deploy.json`:
snapshot every site → back up the app folder and unit → rsync → `.env` (piped, never shown) →
venv/pip as the service user → unit → restart and wait until the app answers on `127.0.0.1:<port>`
→ nginx through the same verify-and-roll-back path → certbot if needed → re-check every site.
If the app does not come up, the old code and unit are restored and restarted.

The default mode is a plan that changes nothing. It refuses to: take a port another process holds,
overwrite a systemd unit someone tuned by hand, delete more than 10 files on the server, or write an
nginx file that would drop certbot's HTTPS. `deploy_rollback` restores an earlier backup.

## Tools

**Read-only, safe any time:** `site_status` (every site, HTTP code, cert expiry) ·
`port_map` · `next_free_port` (checked against live sockets, not a stale README) ·
`nginx_test` · `list_services` · `log_errors` (grouped errors, crashes/restarts, nginx upstream failures per site) · `http_stats` (5xx by path, broken links, probing IPs) · `backup_status` (every DB and whether a usable recent backup exists) ·
`backup_verify` (file check) · `smoke_check` (screenshot every site, compare with its baseline — runs locally)

**Local only:** `smoke_accept` (new baseline images)

**Needs agreement:** `backup_run` and `backup_verify restore=true` · `nginx_apply`, `deploy_app`, `deploy_rollback` (`mode: "apply"`) · `service_control` (`restart`/`start`/`stop`;
`status` is read-only and the default)

## Read the logs without pulling them

`log_errors` and `http_stats` send a small scanner to the server and run it there, so a day of journal
(hundreds of MB) never crosses the wire; only the grouped summary comes back.

```
Services crashing / restarting:
     10×  hifi.service — Failed with result 'timeout'  (12-14 01:51 → 12-14 20:19)
Errors (most frequent first):
     25×  nginx hifi.example.com  connect() failed (<n>: Connection refused) while connecting to upstream  @ http://127.0.0.1:8370
      6×  hifi.service  FileNotFoundError: [Errno <n>] No such file or directory: '…'
          at /home/deploy/hifi/app/server.py:1441 in get_library
```

## Did the deploy break a page?

`smoke_check` opens every site in local headless Chrome, screenshots the first screen and compares it
with the accepted baseline: `CHANGED 63.0%` with a diff image (changed areas in red), `BLANK` for a white
screen or a loader that never finishes, `FAILED` when Chrome got nothing. Run it after a deploy; when a
change was intended, `smoke_accept` makes it the new baseline. Needs Chrome/Chromium on this machine
(`"smoke": {"chrome": "/path"}` if it is not in the usual place).

## Database backups that are proven, not assumed

`backup_status` finds every MariaDB/PostgreSQL database and every SQLite file under the app roots, then
looks for backups anywhere (`/var/backups`, `/root/backups`, the app folders, `/opt`, `/srv`, tar.gz app
archives) and matches them **by what the dump says it contains** (`Database:` header, `pg_restore -l`
dbname), so existing cron/timer backups count. The newest backup of each DB is read to the end: a cut-off
dump shows as BROKEN, not as covered.

`backup_run` (`targets: ["uncovered"]`, test first) dumps what is missing: `mariadb-dump
--single-transaction`, `pg_dump -Fc`, SQLite online backup API, zstd, `0600` in a `0700` folder, checked after
writing. `backup_verify restore=true` loads a dump into `vg_verify_<random>` as a scratch user that can only
reach that database (PostgreSQL: a scratch login over 127.0.0.1), counts tables, drops it. Dumps that contain
`DROP DATABASE`, role/user changes, `SET GLOBAL`, `COPY … PROGRAM` or psql shell commands are refused.

Limits: the restore test runs on the production database server (it needs disk and CPU there; it checks free
space on the data directory first, by estimate). If the server does not allow a TCP password login for the
scratch role, PostgreSQL falls back to an admin session with the role fixed to the scratch role. Backups over
2 GiB are not read to the end in `backup_status`. A tar.gz member counts as a backup of the SQLite file with
the same name without an integrity check (run `backup_verify` on it).

Limits: nginx's default log format has no Host, so the shared `access.log` is not split by site
(per-site logs are). nginx `error.log` times are local time without an offset, so one hour can be
ambiguous on a DST change. A log rotated in the middle of a scan can be missed for that scan.

## Setup

Zero dependencies — Python 3.8+ stdlib and your own `ssh`. Nothing is installed on the server.

```bash
mkdir -p ~/.vps-guard && cp config/example.json ~/.vps-guard/config.json
```

Then edit it:

```json
{
  "host": "198.51.100.10",
  "user": "root",
  "identity": "~/.ssh/id_ed25519",
  "ssh_alias": null,
  "port_range": [8000, 8999],
  "health_timeout": 8,
  "certbot_email": "you@example.com"
}
```

`certbot_email` is only needed for `deploy_app` with `tls`. Optional: `max_deletes` (default 10),
`deploy_roots` (extra folders apps may live under), `paths` (override any server path).

`ssh_alias` uses a `Host` entry from your `~/.ssh/config` instead of host/user/identity.

**Credentials are never stored by this plugin** and never leave your machine: it shells out to
your own `ssh`, using the key you already have. The config file lives outside the repo so it
cannot be committed.

**Claude Code**
```
/plugin marketplace add <path-or-repo>
```
```
/plugin install vps-guard@vps-guard
```

**Antigravity or another MCP client** — register:
```
python3 /path/to/vps-guard/mcp/vps-guard-server.py
```

## Notes from running it on a real box

- A 401 or 403 is **up**, not broken — sites behind basic auth answer that way. Only 5xx or no
  answer at all counts as down.
- Health checks run from the server against `127.0.0.1` with a `Host:` header, so they test nginx
  and the backend rather than your DNS or a CDN.
- `next_free_port` matters more than it sounds: on the box this was built against, 53 of the 1000
  ports in the configured range were already taken.

## License

MIT

## Develop

```bash
bash tests/run.sh   # fake ssh/systemctl/nginx; never touches a server
```
