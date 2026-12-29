# AccountSweep

> Find the accounts tied to your email, check whether those sites were hit by public data breaches, then **choose** what to log out of or revoke. Your AI agent does the legwork; you make every decision.

**Status:** pre-alpha. With Claude Code and its Gmail connector it already finds the accounts tied to your email, checks them for known breaches, suggests what to do, lets you choose in chat with a read-back, does the approved log-outs and revokes in your Chrome (or guides you through them), and saves a report on your computer. Only the steps for removing a Google linked app were followed on a real account, by hand; **the steps for every other site are untested drafts**, so watch the browser closely. The design is in [SPEC.md](SPEC.md).

---

## How it works

AccountSweep has two parts:

- **A local tool** (`accountsweep`, one Rust binary). It does all the work that code can do on its own: grouping your accounts, matching them against breach data, ranking news, recommending actions, tracking what you approved and keeping an audit log. It runs on your machine and keeps its data in a local database in your user folder (encrypted in the Advanced build).
- **An agent skill** (`skill/`). It teaches an AI agent, starting with Claude Code, to drive the tool and to do the few things code can't: talk with you, search your Gmail through its connector, read your account pages in your browser, and click through the log-outs and revokes you approved.

The tool leads the workflow and tells the agent one step at a time what to do. So the agent spends few tokens, and the process is the same on every run.

```
 agent's connectors           local tool                       you              agent in your browser
 ──────────────────           ──────────                       ───              ─────────────────────
 Gmail search  ───┐
 connected apps ──┼─► group ─► breach check ─► recommendations ─► approve ─► log out / revoke, one site at a time
 devices pages ───┘           (HIBP, news)                       (chat)     └─► verified, logged, reported
```

## Basic use (default): nothing to set up

You need an agent with a **Gmail connector** and a **browser connector**, for example Claude Code with Claude in Chrome. In Claude Code, install the plugin:

```
/plugin install accountsweep --marketplace Iioneua/AccountSweep
```

Then ask:

> "Check which accounts use my email and whether any were breached."

The agent installs the tool (for now with `cargo install`, which needs [Rust](https://rustup.rs); checksummed downloads come with v0.1) and walks you through it:

1. It searches your Gmail for sign-up, receipt, password-reset and security-alert emails, account notices (new sign-ins, terms updates), notifications and newsletters. It uses a fixed set of searches defined by the tool and reads only sender, subject and date.
2. It reads your Google and Microsoft "connected apps" and "devices" pages in your browser, if you agree.
3. The tool groups everything by site, checks each site against [Have I Been Pwned](https://haveibeenpwned.com)'s public breach list (free, no key). Recent breach news is a separate check you can ask for afterwards.
4. You get a short numbered list in chat with a recommendation and a reason for each item. Reply with what you want, e.g. `3 logout, 7 revoke`.
5. The tool reads your choices back. Nothing happens until you say **yes**.
6. The agent does each approved item in a browser window you can watch. It stops and hands over at any sign-in, 2FA, CAPTCHA, payment page, or final "delete account" click.
7. You get a report, saved as a web page on your computer: what was found, your plan, what was done (and verified), what failed, and what's left for you (e.g. change your password at a breached site).

No browser connector? Step 2 is skipped, and in step 6 the agent tells you what to do on each site and you do it.

No API keys, no OAuth setup, no terminal needed.

**What reaches your AI provider in Basic mode:** the sender, subject and date of the emails the searches match, the review list shown in chat, and the pages the agent opens during actions. Before anything is read, the tool asks for your consent and says exactly this. You're choosing to trust your AI provider (e.g. Anthropic, for Claude) with that data. **The AccountSweep project never receives any of it:** there are no servers and no telemetry. If you'd rather keep your email headers away from the AI model entirely, use the [Advanced Gmail connection](docs/advanced/gmail-oauth.md).

## Advanced use (opt-in, one feature at a time)

These need an API key, a setup procedure or a few manual steps, so they're off unless you ask for them. So far only the own Gmail connection is built, and it hasn't been tried on a real mailbox yet:

| Feature | What it adds | What it needs |
|---|---|---|
| **Own Gmail connection** | The tool reads your inbox headers directly over Google's read-only `gmail.metadata` access. Headers never pass through the AI model, and the scan can cover the whole inbox | Creating your own Google OAuth client ([step-by-step guide](docs/advanced/gmail-oauth.md), ~10 min), and a new sign-in every 7 days |
| **Per-email breach check** | Checks your *address* (not just the site) against Have I Been Pwned | A paid HIBP API key, stored in your OS keychain |
| **Password-manager import** | Adds sites from a Bitwarden or Chrome/Edge export. The tool drops passwords as it reads, and the agent never opens the file | Exporting the file yourself |
| **Encrypted local database** | Encrypts the tool's local database (SQLCipher, AES-256) with a key kept in your OS keychain. Basic stores it in your user folder with user-only access | Installing the encrypted build |
| **Terminal review** | A full-screen terminal view with search, filters (breach date, leaked data type, source, confidence…) and sorting to review and approve | Running `accountsweep review` in your terminal |

## What it will not do

- No dark-web crawling or illegal sources. Only legitimate breach databases and public news.
- No reading email bodies, and no storing, typing or changing your passwords.
- No bypassing CAPTCHAs, bot detection or 2FA. Those steps are always handed to you.
- No acting without your explicit approval, and no "delete account" clicks on your behalf.
- No claiming you're "safe". "No known breach" only means no public breach is known.

## Design principles

1. **Code first.** Anything deterministic is done by the tool, not by the agent's reasoning.
2. **Basic is simple.** The default needs no keys or setup; everything else is Advanced.
3. **Security sweet spot.** Every protection that costs you nothing is always on: no telemetry, a strict list of allowed hosts, strict checks on everything the agent hands the tool, approval with a read-back, a tamper-evident audit log, and a checksum check on install. Protections that need setup (your own Gmail connection, an encrypted database, keys) are Advanced options. When the simple path means the agent reads your data, the tool asks for your consent first.
4. **Well-known methods for every step:** Google sign-in done the standard way for desktop apps (RFC 8252 with PKCE), the OS keychain for secrets, rustls for TLS, SQLCipher for encryption, and signed release provenance. Details in [SPEC.md §11](SPEC.md).
5. **The human decides.** The tool and agent prepare; you approve; only then does anything happen.

## Guides

- [Quick start](docs/quick-start.md): your first sweep, step by step
- [Install](docs/install.md): download, check and remove the tool
- [Using the terminal](docs/terminal.md): the commands, and where your data is
- [Connect your Gmail directly](docs/advanced/gmail-oauth.md) (Advanced): keep your emails away from the AI

## For terminal users

```bash
accountsweep next                  # what to do now (the agent uses: next --agent)
accountsweep list                  # everything found, with the suggested action
accountsweep show <id>             # one account in detail
accountsweep explain <id>          # why AccountSweep suggests what it does
accountsweep report                # save a report as a web page on this computer
accountsweep log                   # the audit log: what you decided and what was done
accountsweep log --verify          # check that no entry was changed or removed
accountsweep purge --yes           # delete all local data
```

Planned: `list` filters (`--breached --data-class Passwords --sort breach_date`) and `review`, the terminal review (Advanced, M5). The full command list is in [SPEC.md §7](SPEC.md).

## Site recipes

Each site has a small TOML file that describes where its security page is, what to click, and what success looks like. You can add a site without writing Rust.

```toml
name = "Dropbox"
site = "dropbox.com"
serves = ["site"]
status = "draft"             # "verified" + last_verified once followed on a real account
agent_clicks = true          # false = the agent opens the page, you click

[actions.logout]
url = "https://www.dropbox.com/account/security"
steps = ["Under \"Web browsers\", sign out of every session except the current one."]
success = "Only the current browser session is listed under \"Web browsers\"."
```

Recipes may only link to the site itself over HTTPS, and their text may hold no links. The agent always stops at sign-in, passwords, 2FA, CAPTCHAs, payments, a different account and unexpected warnings, whatever the recipe says, and never makes the final click of a deletion. See them with `accountsweep recipes list`; check one you wrote with `accountsweep recipes validate <file>`. The first eight cover Google and Microsoft account pages, Adobe, Canva, Dropbox and LinkedIn. Google's connected apps is verified; the others are drafts until each is followed on a real account.

## Data sources

- **Breaches:** [Have I Been Pwned](https://haveibeenpwned.com)'s public list of breached sites, licensed CC BY 4.0. The tool downloads the whole list (at most once a day) and matches it on your computer; nothing about you is sent.
- **News (on request):** [The GDELT Project](https://www.gdeltproject.org)'s news index, searched for the last 3 months. Not part of the sweep: it runs only when you ask for it and agree, and only the names of the sites found are sent. GDELT refuses many requests, so it may not finish; try again later.

## Limitations

- Google and Microsoft offer no public API for personal accounts to revoke other apps' access or sign out devices. The agent does it in your browser instead.
- Some sites have no "log out everywhere" option. The fallback is changing your password yourself.
- Websites change, and recipes need maintenance. Each recipe records when it was last checked.
- A site-level breach doesn't mean *your* account was in it. The report says which kind of match it is.
- Breach data is incomplete by nature.

## Roadmap

- [x] **M0:** scaffold, licenses, CI, schemas
- [x] **M1:** core, local storage, consent, agent contract, Gmail via connector, grouping, skill v0
- [x] **M2:** breach + news checks, recommendations, chat review and approval, report
- [x] **M3:** audit log ✓, recipes and action cards ✓, acting one approved step at a time with `mark` ✓, connected-apps pages and verification ✓, report and skill ✓, Claude Code plugin ✓. **Basic complete**; all recipes except Google linked apps ship as untested drafts (D142)
- [ ] **M4:** Advanced: own Gmail OAuth ✓; left: per-email HIBP, password-manager import, encrypted database
- [ ] **M5:** Advanced: terminal review with filters
- [ ] **M6:** skill evals, docs, release workflow, v0.1

Later: local web review page, Outlook, 1Password, French/Arabic, winget/Homebrew.

## Contributing

Ideas, site recipes and security reviews are welcome. Please open an issue before large changes. **Never include real emails, tokens or personal data in issues or pull requests.**

## Disclaimer

AccountSweep is provided as is, with no guarantee. It can't make your accounts safe and may fail on some sites. "No known breach" only means no public breach is known to the sources checked. Review every action before approving it; you are responsible for the accounts you act on.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
