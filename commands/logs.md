---
description: What went wrong on the VPS recently — crashes, grouped errors, 5xx
argument-hint: "[since e.g. 1h|24h] [unit]"
---

Arguments: `$ARGUMENTS`

1. Call `log_errors` with `since` from the arguments (default `1h`) and `units` if a unit name was given.
2. If any site shows upstream failures or the user asked about traffic, also call `http_stats` with the same `since`.
3. Report briefly, in this order: services crashing or restarting; the top error groups with their file:line; 5xx paths. Put bot probes and missing static files in one closing line.
4. Read-only. Do not restart anything or edit code unless the user asks; a restart does not fix a crash loop.
