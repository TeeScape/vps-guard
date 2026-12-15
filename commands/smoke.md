---
description: Screenshot every site and compare with the last accepted look — catch pages broken by a deploy
argument-hint: "[domain or URL ...]"
---

Arguments: `$ARGUMENTS`

1. Call `smoke_check`, with `sites` set to the domains/URLs in the arguments if any were given.
2. For every CHANGED or BLANK page, Read its diff image (and the screenshot if needed) and say in one line what looks different.
3. Report briefly: broken pages first (FAILED, BLANK, CHANGED with a 5xx), then other changes, then a count of SAME/NEW.
4. Do not call `smoke_accept` unless the user says the change was intended.
