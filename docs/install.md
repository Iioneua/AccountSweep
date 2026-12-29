# Install

The agent installs the tool for you. This page is for doing it yourself, or checking what the agent did.

> **Before v0.1 is published there are no downloads.** Use [From source](#from-source).

## Download

Get the file for your computer, and `SHA256SUMS`, from the [latest release](https://github.com/Iioneua/AccountSweep/releases/latest):

| Computer | File |
|---|---|
| Windows (64-bit) | `accountsweep-x86_64-pc-windows-msvc.zip` |
| Mac with Apple silicon | `accountsweep-aarch64-apple-darwin.tar.gz` |
| Mac with Intel | `accountsweep-x86_64-apple-darwin.tar.gz` |
| Linux (64-bit, glibc 2.35 or later) | `accountsweep-x86_64-unknown-linux-gnu.tar.gz` |

**Check it before you run it.** The two values must match.

Windows (PowerShell):

```powershell
(Get-FileHash accountsweep-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash
Select-String x86_64-pc-windows-msvc SHA256SUMS
```

Mac and Linux, in the download folder:

```bash
shasum -a 256 --ignore-missing -c SHA256SUMS
```

Then unpack it, move `accountsweep` to a folder on your `PATH`, and run `accountsweep --version`.

The programs aren't signed with a paid certificate, so Windows SmartScreen or macOS Gatekeeper may warn you the first time.

### Check where it was built (optional)

With the [GitHub CLI](https://cli.github.com), this confirms that the file was built by this repository's release workflow:

```bash
gh attestation verify accountsweep-x86_64-unknown-linux-gnu.tar.gz --repo Iioneua/AccountSweep
```

## From source

With [Rust](https://rustup.rs) installed:

```bash
cargo install --locked --git https://github.com/Iioneua/AccountSweep accountsweep
```

## Update

AccountSweep never updates itself. Install the newer version over the old one; your data stays.

## Remove

```bash
accountsweep purge --yes      # deletes everything it stored
```

Then delete the `accountsweep` program, or run `cargo uninstall accountsweep` if you installed from source.
