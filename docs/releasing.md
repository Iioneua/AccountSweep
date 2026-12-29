# Releasing

For maintainers. A tag builds everything and leaves a **draft** release; nothing is public until someone publishes the draft.

## Before v0.1

- [ ] **M3 is merged**, and its recipes were followed on real accounts: revoke a test Google app end to end, and stop at a real sign-in page.
- [ ] The two evals that wait for M3 are written ([evals/README.md](../evals/README.md)).
- [ ] The **(M3)** notes are gone from [quick-start.md](quick-start.md) and [terminal.md](terminal.md), and what they describe was tried.
- [ ] M4 and M5 are confirmed as coming after v0.1. This release plan assumes so; the roadmap lists them first.

## Every release

1. Run `evals/run.sh` on the commit you will tag. Every case must pass.
2. In a pull request, set the version in `Cargo.toml` (`[workspace.package]` and the `accountsweep-core` dependency), and run `cargo check` to update `Cargo.lock`. For v0.1, also:
   - in `SKILL.md`, make the first install choice the release download with the SHA-256 check from [install.md](install.md), and keep `cargo install` as the fallback;
   - remove the "before v0.1" notes from the README, `install.md` and `quick-start.md`.
3. Merge it once CI passes, then tag that commit on `main`:
   ```bash
   git tag -a v0.1.0 -m "AccountSweep v0.1.0"
   git push origin v0.1.0
   ```
4. Wait for the **Release** workflow. It refuses a tag that doesn't match the version in `Cargo.toml`.
5. On the draft release, download the file for your own computer, check it as [install.md](install.md) says, including `gh attestation verify`, and run a sweep with it.
6. Edit the notes and publish.

If something is wrong, delete the draft and the tag, fix it, and start again. After publishing, never replace a file or move a tag: release a new version.
