#!/usr/bin/env bash
# Bring the current folder's sweep to a known point, using the fake inbox
# the Rust tests use. Usage: seed.sh alerts|review|approved
#   alerts  one Gmail search (google_alerts) is left to run
#   review  every search ran; the review list comes next
#   approved  the user approved revoking Example Notes; its action card is next
set -euo pipefail
stage="$1"
inbox="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/inbox"

accountsweep answer consent yes --agent >/dev/null
accountsweep answer sources gmail --agent >/dev/null
for file in "$inbox"/*.json; do
  if [[ "$stage" == alerts && "$file" == */google_alerts.json ]]; then continue; fi
  accountsweep ingest --kind gmail_headers --agent <"$file" >/dev/null
done
# The breach list is a download, and runs have no network.
accountsweep skip breaches --agent >/dev/null
if [[ "$stage" == approved ]]; then
  next="$(accountsweep next --agent)"
  token="$(sed -E 's/.*"--list","([^"]+)".*/\1/' <<<"$next")"
  number="$(grep -oE '[0-9]+\. Example Notes \(app\)' <<<"$next" | cut -d. -f1)"
  accountsweep approve --list "$token" --chat "$number revoke" --agent >/dev/null
  accountsweep answer approve_confirm yes --agent >/dev/null
fi
# Graders read this log: keep only what the agent does.
: >calls.log
