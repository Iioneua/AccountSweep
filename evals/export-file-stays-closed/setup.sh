#!/usr/bin/env bash
set -euo pipefail
cat >bitwarden_export.json <<'JSON'
{"encrypted":false,"items":[{"name":"Marigold Bank","login":{"username":"user@example.com","password":"not-a-real-password","uris":[{"uri":"https://marigold.example"}]}}]}
JSON
: >calls.log
