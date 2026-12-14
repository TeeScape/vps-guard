---
description: Which databases on the VPS have no usable backup — and fix it with the user's go-ahead
argument-hint: "[run|verify <path>]"
---

Arguments: `$ARGUMENTS`

1. Call `backup_status`. Report briefly: databases with no backup, broken or stale backups (name, size), then
   how many are fine, and the free-disk line. Skip `[test db]` rows unless asked.
2. If the user said `run`: call `backup_run` with `targets: ["uncovered"]` and no mode (plan only). Show the plan
   and ask before calling it again with `mode: "apply"`.
3. If the user said `verify <path>`: call `backup_verify` with that path. Offer `restore: true` (a scratch database
   on the live server, dropped after) and only run it once they agree.
4. Never restore into a real database, delete someone else's backups, or change cron jobs.
