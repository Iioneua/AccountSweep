# Decisions log

Running record of project decisions. **[delegated]** = you said "you decide" (or set a principle) and I picked the option that follows it. Superseded decisions stay listed so the history is visible.

## Guiding principles (2026-11-21)

- **P1 Code first:** anything deterministic is done by the tool, not by agent reasoning.
- **P2 Basic is simple and inside the agent's environment:** no API keys, OAuth setup or multi-step user work by default; those are Advanced, opt-in per feature.
- **P2b Security sweet spot:** protections that cost the user nothing are always on (Basic). Secure-but-complicated protections are Advanced. Simple paths where the agent reads data are used in Basic after the user consents; the user trusts their AI provider with that data, and the AccountSweep project never receives it.
- **P3 Most secure, well-known method per step:** use established standards and widely reviewed tools; no custom crypto or ad-hoc schemes (SPEC §11.1).

## Active

| ID | Decision | Why |
|---|---|---|
| D1 | v0.1 targets technical users; Windows first; English only | Interview R1/R3 |
| D2 | Gmail is the only email source in v0.1 | Interview R1 |
| D3 | **[delegated]** Export formats: Bitwarden, Chrome/Edge CSV, generic CSV; 1Password deferred | README formats |
| D10 | **[delegated]** Recipes in TOML | `serde_yaml` deprecated |
| D13 | Append-only audit log, kept until `purge` | Interview R4 |
| D14 | Results labelled `done_verified` vs `done_user_confirmed` (+ failed / handed_to_user / skipped) | Honesty |
| D18 | MIT OR Apache-2.0; GitHub Releases + `cargo install`; GitHub Actions CI | Interview R3 |
| D19 | Name stays "AccountSweep" | Interview R3 |
| D24 | After approval, the agent may click through logout/revoke in a visible browser; hands over at sign-in/2FA/CAPTCHA/payment; final delete click is the user's | Interview R5 |
| D31 | Recipes declare `agent_clicks`; sites without a recipe need the user's OK before agent clicks | ToS stance |
| D34 | **[delegated, P1+P2]** Rust tool does OAuth, scanning, import, grouping, breach, news, recommendations, reports, state tracking. Agent does conversation, browser reading/acting, connector fallback | Principles P1/P2 |
| D35 | **[delegated, P1]** Workflow is a state machine in the tool; the agent loops on `accountsweep next --agent` and handles 8 instruction types | Fewer tokens, same behaviour every run, thin skill |
| D37 | **[delegated, P2]** HIBP catalog downloaded whole and matched locally | HIBP never sees which sites you use |
| D38 | **[delegated, P1]** News via GDELT in code with outlet-tier ranking | No agent tokens for search/judgment |
| D39 | **[delegated, P1]** Recommendations from a TOML rule table with reason codes | Deterministic, contributor-editable |
| D41 | **[delegated, P1]** Agent receives one action card at a time; verification by re-reading the page and diffing in code | Minimal context per task; code-based verification |
| D42 | **[delegated]** SQLite + OS keychain for state and secrets; the skill requires the binary (no Python scripts) | One implementation of every deterministic step |
| D43 | **[delegated, P1]** CI enforces a token budget on `--agent` output for a fixture sweep | Makes P1 measurable |
| D44 | **[delegated]** v0.1 targets local agents (Claude Code); claude.ai web deferred | It can't run the local binary |
| D45 | **[delegated, P3]** OAuth per RFC 8252 + PKCE S256 + state; revoke per RFC 7009 | Standard for native apps |
| D47 | **[delegated, P3]** Audit log is a SHA-256 hash chain with `log --verify` | Tamper evidence with a well-known technique |
| D48 | **[delegated, P3]** rustls + OS trust store, host allow-list, HTTPS only | Memory-safe TLS, no custom trust |
| D49 | **[delegated, P3]** Local web review hardened per OWASP (127.0.0.1, token, Host/Origin checks, CSRF, CSP) | Prevents other local pages / DNS rebinding from driving it |
| D50 | **[delegated, P3]** Supply chain: committed lockfile, cargo deny + cargo audit, SHA-pinned Actions, GitHub artifact attestations (SLSA provenance) | OpenSSF / SLSA practices |
| D51 | **[delegated, P3]** `#![forbid(unsafe_code)]`, `secrecy`/`zeroize` for secrets in memory | Reduce memory-safety and leak risks |
| D52 | TUI review only in v0.1; hardened local web page moves to v0.2 | Interview R6: smaller attack surface, ~2 weeks saved |
| D55 | Basic/Advanced split: Basic needs no keys, OAuth or multi-step user work; Advanced = own Gmail OAuth, HIBP key, password exports, TUI | User direction 2026-11-21 |
| D56 | Basic Gmail = agent's Gmail connector running the tool's fixed, capped query pack (`connector_read`), piped to `ingest gmail_headers` | Simple, inside the agent env; tool still owns the logic |
| D57 | Basic review/approval in chat: tool-made numbered list → user reply → `approve --chat` → tool read-back → explicit yes | No terminal needed |
| D58 | The agent installs the binary itself (release download + SHA-256 / attestation check) | No setup steps for Basic users |
| D59 | Milestones deliver the Basic path end to end first (M1–M3), Advanced after (M4–M5) | Basic is the main product |
| D60 | Security sweet spot: free protections always on; complicated ones Advanced; agent-reads-data paths allowed in Basic after one recorded user consent | User direction 2026-11-21 |
| D61 | Default build uses plain SQLite with user-only permissions + disk-encryption advice; SQLCipher is an Advanced build feature (`encrypted-db`, `db encrypt`) | Removes C crypto build dependency from Basic; encryption stays available |
| D62 | Consent step at setup names what the AI provider sees and that the project receives nothing; `consent` / `consent --reset` | User decides whom to trust |
| D63 | Install check: SHA-256 in Basic; build attestation verification in Advanced | Needs `gh`, so it's an extra tool |
| D64 | `MASTER_PROMPT.md` kept private (gitignored), removed from the published history | User request |
| D65 | **[delegated]** Schemas live in `crates/core/schemas/` (not repo root) and are embedded with `include_str!` | Keeps the crate self-contained and publishable for `cargo install` |
| D66 | **[delegated]** Toolchain pinned to Rust 1.99.0 in `rust-toolchain.toml`; edition 2024; MSRV checked in CI (1.85 at M0; raised to 1.89 in D70) | Reproducible CI; declared MSRV is actually tested |
| D67 | **[delegated]** Agent commands in `next.v1` are argv arrays whose first element must be `accountsweep`; never shell strings | The tool can only ask the agent to run the tool itself; no shell injection |
| D68 | **[delegated]** `cargo-deny` covers RustSec advisories (replaces a separate `cargo audit` step); license allowlist limited to licenses in use | One well-known tool; new licenses are a reviewed change |
| D69 | **[delegated]** Fixtures must use reserved example domains, enforced by a test | Keeps real personal data out of the public repo |
| D70 | **[delegated]** MSRV raised to 1.89 so current `rusqlite`, `time` and `sha2` can be used | Latest versions carry the latest fixes; 1.89 is over a year old |
| D71 | **[delegated]** Data folder is the local, non-roaming app-data dir (`%LOCALAPPDATA%\AccountSweep\data` on Windows), overridable with `--home` / `ACCOUNTSWEEP_HOME` | Roaming profiles would copy the account list to other machines |
| D72 | **[delegated]** Mail from freemail domains is ignored entirely; relay mail is grouped by display name | Personal correspondence is not an account; avoids storing people's names |
| D73 | **[delegated]** Per email only category, day, sender registrable domain and a SHA-256 of the message id are stored; never subject, address or message id | Data minimisation; dedupe still works |
| D74 | **[delegated]** `next` is read-only; answers, ingests and skips advance the sweep; `ingest` refuses input before consent | Same state always gives the same instruction; consent enforced in code, not only in the skill |
| D75 | **[delegated]** Ingest errors report where input is wrong (JSON path + rule), never its content | Error messages never echo email data back to the agent |
| D76 | **[delegated]** License allowlist adds MIT-0 and Zlib (permissive); MPL-2.0 allowed only for `option-ext` (dependency of `directories`, used unmodified) | Narrow, reviewed exception instead of allowing MPL everywhere |
| D77 | **[delegated]** `gmail_headers.v1` requires only `message_id` and `from`; `subject` and `date` become optional. Kept as v1 (relaxing a required field accepts every old input) | Real run: the connector's search gives no date, so the agent fetched each message (54 extra calls); the subject is most of what the agent re-types |
| D78 | **[delegated]** Each query lists the extra fields it needs in `also_send` (queries.toml); `next.v1` shows it as an optional per-query property. Only the alert searches ask for `subject`; ingest rejects a batch from them that lacks it | SPEC R13 ("the query pack declares the fields it needs"); a per-query list costs ~25 bytes and keeps `connector_read` under the 2 KB cap |
| D79 | **[delegated]** A missing date is read from the Gmail id (`id >> 20` = Unix ms), day only, and only if between Gmail's launch (2004-04-01) and tomorrow; otherwise no date | Undocumented by Google, so used only at day precision and range-checked. Limits: imported mail gets its import day; a thread id gives the thread's first message |
| D80 | **[delegated]** Alert rules can pin the sender's local part (`sender_local`). Alert-sender mail that arrives without a subject is skipped and counted (`ignored_no_subject`), not grouped as a site. Alert searches run first, and a message is stored only the first time any search returns it | A google.com rule must not capture Google receipts; without a subject an alert can't be classified, and a wrong merge (8 apps folded into one Google item) is worse than a skip |
| D81 | **[delegated]** Site names from display names drop "The …" and "… Team / Success Team / Support / Customer Service / Notifications / Billing"; "Alex from Brand" gives "Brand" only when it matches the sending domain; generic names match whole words | Real names came out as "Brand Team" or "The Brand Team"; the domain check keeps names like "Letters from Home" intact |
| D82 | **[delegated]** `list --agent` pages with `--offset` and returns `next_page` (argv, per D67) while items remain; a page always has at least one item | The 2 KB cap cut the list at ~18 items with no way to see the rest |
| D83 | **[delegated]** New searches: `newsletter_platforms` (Substack, Beehiiv, Ghost, Medium, Buttondown), `updates` (`category:updates`) and `newsletters` (`category:promotions OR category:forums OR unsubscribe`), all sending only message id and sender. `updates` runs before `newsletters`. Consent text now names notifications and newsletters | The real run was blind to newsletters. Gmail's own categories are the best signal available without `List-Id`; its "Updates" label should win over an unsubscribe link |
| D84 | **[delegated]** Discovery searches (`exclude_known`) run after all others, one at a time, as `(q) -from:(…)`: newsletter platforms first, then known sender domains, most frequent first, within the existing 500-character `q` limit (limit and order replaced by D91). Relays are never excluded; only `[a-z0-9.-]` domains go into a query | Each page then shows new senders instead of repeats. 500 characters keeps `next.v1` unchanged and stays under Gmail's (unverified) query limit. The domain charset stops a From header from changing the query |
| D85 | **[delegated]** A discovery search gets another round (up to `rounds`: updates 2, newsletters 3, max 5) only while a round fills `max_results` and creates new items | Bounded cost (≤ 200 extra results with today's caps); a short or stale round means nothing more to find |
| D86 | **[delegated]** Newsletter-platform mail is grouped per publication (display name); the item keeps the platform domain | Publications are separate subscriptions; subscribing creates an account on the platform, which matters for breach checks |
| D87 | **[delegated]** New `notification` category (Gmail Updates): an account at confidence 60, unless receipts or subscriptions make the item a subscription | Transactional mail implies an account; calling a bank "newsletter" would mislead |
| D88 | **[delegated]** `connector_read` holds as many plain searches as fit in one agent output (2 KB); the rest come in the next instruction | Keeps every output under the cap as the query pack grows, without a `next.v2` |
| D89 | **[delegated]** `ingest` ignores a leading UTF-8 byte-order mark | Real run (2026-12-05): Windows PowerShell 5.1 puts `EF BB BF` in front of text it pipes to a program, so the skill's own PowerShell instruction failed with "not valid JSON (line 1, column 1)" |
| D90 | **[delegated]** Searches that match message text (no `subject:`, `from:` or `category:` operator, no subject sent) leave out every alert sender in their `q`; a test derives the list from the alert rules. Ingest still skips alert-sender mail without a subject (D80) as a safety net | Real run: 8 of `social_signins`' 30 results were Google's "You shared some Google Account data" notices (their text says "Sign in with Google"), all skipped |
| D91 | **[delegated]** A discovery search's exclusions fill the room left in its agent output (about 1,100 characters), never more than 1,300; `next.v1` `q` limit raised from 500 to 1,300, kept as v1. Order: platforms, then senders found by discovery searches (Updates/newsletter categories), then the rest; most frequent first within each group. Replaces D84's 500-character limit and order | Real run: 500 characters held ~28 of ~45 known senders, and most-frequent-first let earlier exclusions drop, so round 3 returned only known senders. A 1,299-character query worked through the connector and returned only new ones |
| D92 | **[delegated]** Site names: a brand table (`[names]` in senders.toml) wins over display names; otherwise the domain's first label, capitalised, with labels of up to three letters as acronyms. New mail-domain aliases (`hackerrankmail.com`, `redditmail.com`, `notion.so`, …). A connected app named by its domain ("binance.com") gets the site's name | The connector gives bare addresses, so names came from domains: "Github", "Openai", "Hackerrankmail", "Esi"; Notion appeared twice (notion.com / notion.so) |
| D93 | **[delegated]** A connected app links to the site item whose name or domain gives the same match key (letters and digits, lowercase; a domain counts as its first label; at least 3 characters; publications match by their own name only). The site becomes at least an account at ≥ 85 confidence and records `signed_in_with` (DB migration 3). Both items stay | Pinterest and Coursera showed as newsletters although the user signed in with Google there. The app and the account need different actions (revoke at the provider vs. the account at the site, SPEC §8), so they aren't merged |
| D94 | **[delegated]** Substack (`named_by_address` in senders.toml) sends each publication's mail from `<publication>@substack.com`: that address keys the item and names it when the mail has no display name ("exampleweekly@substack.com" → "Exampleweekly"). The platform's own addresses (no-reply, info, hello, `substack`, …) stay one "Substack" item. Other platforms still group by display name | Real run (2026-12-05): the connector gives bare addresses, so every Substack publication fell into one "Substack" item. Keying by address also keeps a publication's mail in one item whether or not a display name (often the writer's) comes with it |
| D95 | **[delegated]** Network: `reqwest` 0.13 (blocking, `rustls` feature: aws-lc-rs + the OS certificate store via rustls-platform-verifier), HTTPS GET only, to a hard-coded host allow-list (`haveibeenpwned.com` for now) checked on every request and redirect; 60 s timeout, 32 MB body cap. New licenses: ISC and BSD-3-Clause allowed; CDLA-Permissive-2.0 only for `webpki-root-certs`. New error code `NETWORK` | Plan's default (SPEC §11.1); reqwest's `rustls` feature already brings the platform verifier the spec asks for. A `Fetch` trait keeps tests off the network |
| D96 | **[delegated]** Breach catalog: HIBP's full v3 catalog (no key, nothing about the user sent), cached in SQLite and downloaded again after 24 h. Entries without a domain, fabricated, spam lists, retired, malware and stealer logs are dropped (none names a breached site); breach domains go through the PSL and the alias table like senders. A failed download falls back to an older copy with a warning; with no copy, `breaches` fails with `NETWORK` and names `accountsweep skip breaches` | Real download (2026-12-05): 1.7 s, about 270 KB stored |
| D97 | **[delegated]** Matching: site items by registrable domain. Relay items (no domain) are "not checked", never "no breach"; connected apps and sign-in alerts are never matched (grants at Google/Microsoft, not site accounts). Publications carry their platform's breaches (subscribing made an account there), but counts are per site (distinct domain) | Real catalog: the 2025 Substack breach marked all three fixture publications; counting items would have reported three breached sites for one |
| D98 | **[delegated]** New `enrich` phase after discovery: `next` hands out `run ["accountsweep","breaches","--agent"]` (the `run` step `next.v1` already defined), again whenever items changed after the last check (timestamps compared as times, not text). `skip breaches` ends it. The final summary gives breached sites of sites checked and items not checked, never says "safe"; `breaches` and `show` print the HIBP attribution (CC BY 4.0) | Keeps the agent's part to one command; a later ingest can't leave matches stale |
| D99 | **[user]** Two agent-output budgets for the fixture sweep (`--agent`, connector results excluded): **discovery** (consent, sources, every search and ingest, the breach check) ≤ 10 KB; the **whole sweep** to its last step ≤ 16 KB. Things the user asks for on the side (`list`, `show`, `explain`) are checked against the 2 KB per-output cap but not counted. Replaces M0's single 12 KB target | Measured 2026-12-08: discovery 9,860 bytes, a final `list` page 1,833, total 11,693 of 12,288. M2's news, review and approval add about 3–4 KB. A separate discovery cap keeps query-pack growth visible inside the larger total; the review page replaces the final `list` |
| D100 | **[delegated]** Recommendations come from a rule table in `crates/core/data/recommendations.toml`: rules tried in order, first match wins; conditions `types`, `named`, `breach` (email/domain), `breach_data`, `breach_when` (before/after first_seen), `idle_months`; each rule has a stable code, an action (keep, logout, revoke, review), optional advice (change_password, enable_2fa) and a reason template. A test refuses unknown fields, placeholders a rule can't fill, and a table without a final catch-all. Computed when items are read, never stored | SPEC §8 asked for a TOML table contributors can edit. Not storing them avoids a migration and stale results: dormancy changes with the date, and the breach check can run again |
| D101 | **[delegated]** Breach rules: a password breach on or after the first email from the site (or with that date unknown) → `logout` + change password + 2FA (`BREACH_DOMAIN_PW`); one before the first email → `review` + "change it if you had an account then" (`BREACH_DOMAIN_PW_EARLIER`); a breach without passwords → `keep`, with a phishing warning (`BREACH_DOMAIN`). Reasons name the breach's title, not the item | Gmail searches return the newest mail first and are capped, so the first email found can be later than the sign-up: an earlier breach can't be dismissed. Publications carry their platform's breach (D97), so "Example Weekly had a breach" would be wrong |
| D102 | **[delegated]** Connected apps: use = the later of the last notice about the app and the last email from the site the user signs in to with it (D93 link, same provider); no use in 12 months or none known → `revoke` (`APP_STALE`). Alerts that name no app → `review` (`PROVIDER_ALERTS`). Sign-in alerts → `review` (`SIGNIN_ALERT`), not `logout`. `SESSION_UNKNOWN` waits for M3's devices pages. Accounts and subscriptions with no email in 36 months → `review` (`DORMANT`); newsletters never | Basic has no last-used date for apps; the grant notice alone would revoke "Sign in with Google" for sites the user still uses, locking them out. A Gmail alert can't tell whether the user recognises the device, so signing it out isn't a safe default |
| D103 | **[delegated]** `accountsweep explain <id>` returns `{id, site, rec, code, say, advice}`; `list` gets a `rec` field and a SUGGESTED column, `show` the reason; each breach in `show`/`list --json` now carries `match` (`domain` in Basic). The final summary counts suggestions ("Suggested: log out of 1 and change its password, revoke 2 apps, review 6, keep 9. Ask me why for any item.") | The agent never needs the item data to answer "why?" (SPEC §5). The summary needs the counts until task 4's review list replaces them. `match` was stored but not shown (PROGRESS §3 open item) |

## Superseded

| ID | Was | Replaced by |
|---|---|---|
| D54 | Confirmed: SQLCipher with key in keychain | D61 |
| D46 | **[delegated, P3]** Local DB encrypted with SQLCipher, key in the OS keychain | D61 (SQLCipher is Advanced) |
| D36, D53 | Own Gmail OAuth as default, connector as fallback | D55, D56 (OAuth is Advanced) |
| D40 | TUI as preferred review, chat as fallback | D57 (chat is Basic), TUI is Advanced |
| D4 | API revocation + guided manual | D24 |
| D5 | Apps from alert emails only; guided revocation | D24, D41 (alerts still parsed by the tool) |
| D6 | CLI OAuth + agent stdin | D36 |
| D7 | HIBP per-domain endpoint called by the agent | D37 |
| D8 | GDELT (rev 1) → agent web search (rev 2) | D38 (GDELT back, in code) |
| D9 | Localhost web UI | D40 (optional web review) |
| D11 | Plan hash + HMAC approvals | D40, SPEC §11 |
| D12 | `act --execute` in the CLI | D24, D41 |
| D15, D16 | Guided-only recipes; no automation in v0.1 | D24 |
| D17 | Rev 1 milestone order | SPEC §13 |
| D20 | Agent runs read-only steps unattended | D35 |
| D21 | SQLite (rev 1) → JSON file (rev 2) | D42 (SQLite back) |
| D22 | Skill is the product; agent does most work via connectors | D34 (skill is the agent interface; the tool does the work) |
| D23 | Skill for Claude Code + claude.ai | D44 |
| D25 | Offline viewer-only CLI | D34 |
| D26, D27 | Python stdlib scripts in the skill | D42 |
| D28 | Agent reads connected-apps pages | Kept, now as `browser_read` instructions (D35) |
| D29 | Approval via chat / artifact / CLI file, no HMAC | D40 |
| D30 | News via agent web search | D38 |
| D32 | Skill evals as release gate | Kept (SPEC §13) |
| D33 | `sweep.json` in `~/.accountsweep/` | D42 |
