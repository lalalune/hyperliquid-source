# Node #115 research status

Only node #115 is an active implementation target. Current scope, component
gates and compared bytes are generated in [PROGRESS](../docs/PROGRESS.md).
Retired-release artifacts, unsupported implementations and their dedicated
research tooling have been removed from the active tree and remain in Git.

The migration retains five existing #115 Rust components and adds validated
unsigned128-to-binary64 and tagged-count migrations. Shared analysis helpers remain only because
the #115 validators depend on them. Their old target-specific entry points have
been removed. [Migration provenance](migration.json) records the source hashes.

No full node build, current-network compatibility or whole-ELF equivalence
is claimed; component gate state is the generated record above.

## Status log

- **2026-12-11.** 230 contributor pull requests, `develop` and two local
  branches were merged into `main`. The
  [module and gate review](work-items/RE-001-node115-progress-review-2026-12-11/README.md)
  built and tested all 303 registered implementation paths: 288 build, 1,676
  Rust tests pass, 0 fail, and 37 paths have no Cargo manifest. Only 10 of the
  69 accepted gates are fully supported by their evidence; the 2026-11-27
  acceptances in `progress.json` are unchanged pending a maintainer decision.
  Compared `.text` stands at 29.95026% (28.14197% raw-equal), with 1.52046% in
  first-party windows. Whole-ELF equivalence and an integrated node remain open.
  The review fixed one merge defect, duplicate `serde`/`serde_json` keys in
  `src/hl-node/Cargo.toml`, and registered six crates that had no owning
  component.
