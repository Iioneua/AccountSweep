# Using the terminal

The agent drives these commands for you, but they also work by hand. `accountsweep <command> --help` explains each one.

| Command | What it does |
|---|---|
| `accountsweep next` | Says what to do now |
| `accountsweep list` | Lists everything found, with the suggested action |
| `accountsweep show <id>` | Shows one account in detail |
| `accountsweep explain <id>` | Says why it suggests that action |
| `accountsweep breaches` | Checks the sites found against the public breach list |
| `accountsweep approve --reset` | Forgets your choices and shows the list again |
| `accountsweep report` | Saves the report as a web page |
| `accountsweep consent` | Shows what you agreed to; `--reset` withdraws it |
| `accountsweep purge --yes` | Deletes all local data |

**(M3)** The browser actions add `accountsweep log` (what was decided and done; `--verify` checks that no entry was changed) and `accountsweep recipes list` (the sites it has steps for). They aren't merged yet.

Searching Gmail needs an agent with a Gmail connector. The tool can't sign in to Gmail by itself yet.

## Options

- `--json` prints one line of JSON, for scripts.
- `--home <folder>`, or the `ACCOUNTSWEEP_HOME` variable, keeps the data somewhere else.

## Where your data is

By default it's in your local app-data folder; on Windows that is `%LOCALAPPDATA%\AccountSweep\data`. It holds the sites found, your choices and the report, and never an email's subject, body or sender address. It isn't encrypted, so turn on BitLocker or FileVault.
