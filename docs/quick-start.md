# Quick start

Find the accounts tied to your Gmail address, see which sites had a known breach, and decide what to do. It needs no API keys and no setup beyond the install.

> **Watch the browser steps (3 and 7).** Only the steps for removing a Google linked app were followed on a real account. The steps for the other sites are **untested drafts**: the agent says "Draft steps" on those, and stops when a page doesn't look as expected. The checks look for English page texts, so pages in another language stop too.

## What you need

- [Claude Code](https://code.claude.com/docs/en/overview) on your computer, with the **Gmail connector** turned on.
- The Claude in Chrome extension, if you want the agent to do the log-outs and revokes for you. Without it, the agent tells you each step and you do it.
- The AccountSweep plugin. In Claude Code, run `/plugin install accountsweep --marketplace Iioneua/AccountSweep`.
- The `accountsweep` tool. The agent installs it for you, or see [Install](install.md).

## Your first sweep

Ask:

> Check which accounts use my email and whether any were breached.

1. **You agree first.** The tool says what your AI provider will see (sender, subject and date of matching emails) and asks for a yes. Nothing is read before that.
2. **The agent searches your Gmail** with a fixed set of searches: sign-ups, receipts, password resets, security alerts, notices and newsletters. It never opens an email.
3. **It reads your Google and Microsoft account pages,** if you pick that: the names of connected apps and signed-in devices.
4. **The tool checks for breaches** against Have I Been Pwned's public list. It downloads the whole list and compares on your computer, so nobody learns which sites you use.
5. **You get a numbered list,** most urgent first, with a suggestion for each item.
6. **You choose, then confirm.** The tool reads your plan back, and only your "yes" to that approves it. An approval lasts 24 hours.
7. **The agent carries out the plan,** one site at a time, in a window you can watch. It hands over to you at any sign-in, code, CAPTCHA or payment, and you always make the last click that deletes an account.
8. **You get a report,** saved as a web page on your computer.

## Replying to the list

| You type | It means |
|---|---|
| `1 logout, 5 6 revoke` | those actions for those numbers |
| `revoke 2-4` | a range |
| `1 3` | the suggested action for 1 and 3 |
| `suggested` | every log-out and revoke it suggested |
| `more` | the next page |
| `none` | change nothing |

The actions are `logout`, `revoke`, `delete` and `keep`.

## Other things to ask

- "Why do you suggest that for number 3?"
- "What was done?"
- "I want to change my choices."
- "Is there recent news about these sites?" This sends the names of the sites found to a public news index, so the agent asks first.
- "Stop sharing my email with you."
- "Delete my data." This removes everything AccountSweep stored on your computer.

## Good to know

- **"No known breach" doesn't mean safe.** It means no public breach of that site is on the list. And a breached site doesn't mean your account was in the breach.
- **The report holds your whole account list.** Keep it private.
- **The local data isn't encrypted.** Turn on BitLocker or FileVault.
- What it can and can't protect you from is in [SECURITY.md](../SECURITY.md).

## If something goes wrong

| What you see | What to do |
|---|---|
| The agent has no Gmail connector | Turn it on in Claude, then ask again. Without it, there is nothing to search |
| The breach list can't be downloaded | Check your connection and ask again, or tell the agent to go on without it |
| "The items changed since the list was shown" | Reply to the new list; the numbers may have moved |
| The agent stops at a sign-in page or a code | Do that part yourself in the browser, then say "continue", or leave it for later |
| An account is missing | The searches only find accounts that sent you mail you still have |

To use the tool without an agent, see [Using the terminal](terminal.md).
