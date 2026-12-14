# Changelog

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
