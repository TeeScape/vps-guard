---
description: Show every site on the VPS with its HTTP status and certificate expiry
---

Call `site_status` and report it for a human:

1. Lead with the count: how many sites, how many answering.
2. List anything **not** answering first — that is the only part that is urgent.
3. Then any certificate expiring within 21 days, soonest first.
4. Treat 401/403 as healthy; several sites sit behind basic auth. Only 5xx or no answer is broken.
5. Keep the rest to one line: "the other N are fine".

Do not change anything. This command is read-only.
