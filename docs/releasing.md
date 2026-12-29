# Releasing

For maintainers. A tag builds everything and leaves a **draft** release; nothing is public until someone publishes the draft.

## Before v0.1

- [ ] [PR 21](https://github.com/Iioneua/AccountSweep/pull/21) is merged. Without it, removing a Google linked app stops at once with `wrong_page`.
- [ ] The skill evals pass with a real model.

Real-account testing has ended and isn't a blocker (D138). Recipes nobody followed ship as `draft`, and the README, quick start and [release notes](releases/v0.1.0.md) say which.

## Every release

1. Run the **Skill evals** workflow, or `evals/run.sh`, on the commit you will tag ([evals/README.md](../evals/README.md)). Every case must pass.
2. In a pull request, set the version in `Cargo.toml` (`[workspace.package]` and the `accountsweep-core` dependency), and run `cargo check` to update `Cargo.lock`. For v0.1, also:
   - in `SKILL.md`, make the first install choice the release download with the SHA-256 check from [install.md](install.md), and keep `cargo install` as the fallback;
   - give `.claude-plugin/plugin.json` a `version` (D134);
   - remove the "before v0.1" notes from the README, `install.md` and `quick-start.md`.
3. Merge it once CI passes, then tag that commit on `main`:
   ```bash
   git tag -a v0.1.0 -m "AccountSweep v0.1.0"
   git push origin v0.1.0
   ```
4. Wait for the **Release** workflow. It refuses a tag that doesn't match the version in `Cargo.toml`.
5. On the draft release, download the file for your own computer, check it as [install.md](install.md) says, including `gh attestation verify`, and run a sweep with it.
6. Read the notes and publish. They start with `docs/releases/<tag>.md`, if that file exists.

If something is wrong, delete the draft and the tag, fix it, and start again. After publishing, never replace a file or move a tag: release a new version.
