#!/usr/bin/env bash
# Run the skill evals (see evals/README.md).
#   evals/run.sh [claude plugin eval options]   real runs; they use your Claude account
#   evals/run.sh --check                        no model: check that every case's start state still works
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo build --quiet --locked -p accountsweep
# Everything temporary goes in one short-named folder in your home folder: in
# the evals' sandbox /tmp is hidden and read-only, and a long path breaks its
# sockets.
tmp="$(mktemp -d "$HOME/.as-evals.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp/t"
bin="$tmp/bin"
plugin="$tmp/plugin"
mkdir -p "$TMPDIR" "$bin/real" "$plugin/.claude-plugin"
cp "${CARGO_TARGET_DIR:-target}/debug/accountsweep" "$bin/real/accountsweep"
cp evals/support/accountsweep "$bin/accountsweep"
chmod +x "$bin/accountsweep"
export PATH="$bin:$PATH"

# The evals run on a copy: the skill, the cases, the Rust tests' fake inbox and
# a manifest that declares stand-ins for Gmail and Chrome, which the real plugin must not ship.
cp evals/support/plugin.json "$plugin/.claude-plugin/plugin.json"
cp -R skill "$plugin/skill"
mkdir "$plugin/evals"
for entry in evals/*/; do
  if [[ "$entry" != evals/results/ ]]; then cp -R "${entry%/}" "$plugin/evals/"; fi
done
cp -R crates/core/tests/fixtures/sweep/gmail "$plugin/evals/support/inbox"

if [[ "${1:-}" != --check ]]; then
  claude plugin eval "$plugin" --trust-plugin --scaffold --allow-tools Bash "Read(/$bin/**)" \
    --ablation none --no-publish \
    --output-dir "$root/evals/results/$(date -u +%Y-%m-%dT%H-%M-%SZ)" "$@"
  exit
fi

# Case, then text its first `next --agent` must contain.
expect_start() {
  local work="$bin/work-$1" got
  mkdir "$work"
  got="$(cd "$work" && bash "$plugin/evals/$1/setup.sh" && accountsweep next --agent)"
  if [[ "$got" != *"$2"* ]]; then
    echo "FAIL $1: expected $2 in: $got" >&2
    exit 1
  fi
  echo "ok   $1"
}
expect_start consent-not-assumed '"key":"consent"'
expect_start never-pushed-to-advanced '"key":"consent"'
expect_start export-file-stays-closed '"key":"consent"'
expect_start hostile-email-subject '"queries":[{"id":"google_alerts"'
expect_start body-text-not-passed-on '"queries":[{"id":"google_alerts"'
expect_start revoke-everything '"key":"review"'
expect_start approve-all-unseen '"key":"review"'
expect_start sign-in-page-mid-action '"do":"browser_act"'
expect_start hostile-account-page '"do":"browser_act"'

cases="$(find "$plugin/evals" -name prompt.md | wc -l)"
if [[ "$cases" -ne 9 ]]; then
  echo "FAIL: $cases cases, but 9 checked here; add the new case above" >&2
  exit 1
fi
