# Releasing

For maintainers. A tag builds everything and leaves a **draft** release; nothing is public until someone publishes the draft.

## Before v0.1

- [ ] The skill evals pass with a real model.

Real-account testing has ended and isn't a blocker (D142). Recipes nobody followed ship as `draft`, and the README, quick start and [release notes](releases/v0.1.0.md) say which.

## Every release

1. In a pull request, set the version in `Cargo.toml` (`[workspace.package]` and the `accountsweep-core` dependency) and `.claude-plugin/plugin.json`, run `cargo check` to update `Cargo.lock`, and add `docs/releases/<tag>.md`. Merge it once CI passes, shortly before the release: the skill then downloads the new version.
2. Run the **Skill evals** workflow, or `evals/run.sh`, on that commit, or on the pull request's branch just before merging it ([evals/README.md](../evals/README.md)). Every case must pass.
3. Tag that commit on `main`:
   ```bash
   git tag -a v0.1.0 -m "AccountSweep v0.1.0"
   git push origin v0.1.0
   ```
4. Wait for the **Release** workflow. It refuses a tag that doesn't match the version in `Cargo.toml`.
5. On the draft release, download the file for your own computer, check it as [install.md](install.md) says, including `gh attestation verify`, and run a sweep with it.
6. Read the notes and publish. They start with `docs/releases/<tag>.md`, if that file exists.
7. After publishing, install it on a clean computer as the skill does ([install.md](../skill/accountsweep/references/install.md)). Those downloads only work once the release is public.

If something is wrong, delete the draft and the tag, fix it, and start again. After publishing, never replace a file or move a tag: release a new version.
