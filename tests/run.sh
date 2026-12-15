#!/usr/bin/env bash
# Runs the deploy tests against fake ssh/systemctl/nginx/curl/ss/certbot. Never touches a server.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m py_compile mcp/vps-guard-server.py mcp/deploy.py mcp/logwatch.py mcp/logscan.py mcp/dbbackup.py mcp/dbscan.py mcp/visualsmoke.py
python3 -c "import json; [json.load(open(p)) for p in ('.claude-plugin/plugin.json', '.claude-plugin/marketplace.json', 'config/example.json')]"
python3 -W ignore tests/test_logwatch.py
python3 -W ignore tests/test_dbbackup.py
python3 -W ignore tests/test_visualsmoke.py
python3 -W ignore tests/test_deploy.py
