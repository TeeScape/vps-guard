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

## Tools

**Read-only, safe any time:** `site_status` (every site, HTTP code, cert expiry) ·
`port_map` · `next_free_port` (checked against live sockets, not a stale README) ·
`nginx_test` · `list_services`

**Needs agreement:** `nginx_apply` (`mode: "apply"`) · `service_control` (`restart`/`start`/`stop`;
`status` is read-only and the default)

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
  "health_timeout": 8
}
```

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
