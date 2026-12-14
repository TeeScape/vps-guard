# Changelog

## 0.4.0 — 2026-12-15
### Added
- `backup_status`: inventory of MariaDB, PostgreSQL and SQLite databases, each matched to its newest backup by
  dump content (also tar.gz app archives and this tool's own runs); the newest one is checked to the end, so a
  cut-off dump is BROKEN, not covered. Free disk and a warning above 90%.
- `backup_run` (test/apply): dumps uncovered or named databases into `/var/backups/vps-guard/db/<run>/`
  (`0700`, files `0600`, zstd), refuses below the disk reserve, skips DBs over `max_size_mb` unless named,
  prunes only its own marked runs older than `keep_days`, never the newest.
- `backup_verify`: full-read file check; `restore: true` loads into a scratch database as a scratch
  user/role and drops both; refuses dumps that reach outside one database.
- `/vps-guard:backup` command.

## 0.3.0 — 2026-12-14
### Added
- `log_errors`: journal + nginx error log for a window (30m–7d), grouped: Python tracebacks by exception
  and the app's own frame (whether a traceback arrives one line per entry or in one message), ERROR /
  priority ≤3 lines, systemd crash and restart messages, kernel OOM kills, nginx upstream failures grouped by
  server block and upstream. Probes blocked by nginx rules/rate limits and missing static files are kept apart.
- `http_stats`: access logs (current and rotated .gz in the window): 5xx rate and paths (ids and query strings
  collapsed), 4xx that are not bot probes, slow requests when `$request_time` is logged, peak per minute,
  probing IPs.
- Both run a stdlib scanner on the server and return only the summary. Aggregation is bounded (20000 groups),
  and the report says when it was truncated.
- `/vps-guard:logs` command.
### Fixed
- Test fakes used pid 1 for the app's listener, so on Linux CI the owner check read the real init's cgroup.
### Known limits
- Rotation during a scan can miss part of one file; nginx error.log local times are ambiguous in a DST hour.

## 0.2.0 — 2026-12-14
### Added
- `deploy_app`: deploy a python / php / static app from its `deploy.json`. Default mode is a plan that
  changes nothing (port check, rsync changes, unit and nginx diffs, steps, blockers). Apply backs up the
  app folder and unit, rsyncs, writes `.env` through a fresh temp file (mode 600, values redacted from
  everything returned), creates the venv and runs pip as the service user, installs the unit, restarts it
  and waits until the app — and only the app's own unit, checked by cgroup — answers on its port. If it
  does not come up, code and unit are restored and the old service restarted (a failed first deploy
  removes what it created). nginx goes through the same test/reload/verify/rollback as `nginx_apply`;
  certbot runs when tls is on and there is no certificate.
- Blockers: port held by another process; a live unit not written by vps-guard (`unit: keep|replace`);
  more than `max_deletes` (10) files deleted by rsync (`allow_mass_delete`); an nginx file that drops
  certbot's HTTPS; `remote_dir` that is not the app's own folder or resolves through a symlink.
- `deploy_rollback`: restore an earlier backup, only to the folder and unit it was taken from.
- Every server path is configurable under `paths`; `tests/` runs the whole deploy against fakes.

### Fixed
- `nginx_apply` rollback now also puts the `sites-enabled` link back the way it was.

### Known limitations
- node/pm2 apps and apps under another site's path are not deployed (use `nginx: null`).
- The certbot guard checks for `listen 443` and `ssl_certificate` text, not per-hostname TLS.
- Secrets shorter than 6 characters are not redacted from returned logs.
- Backups are a full copy of the app folder; a live database in that folder is copied as-is.
