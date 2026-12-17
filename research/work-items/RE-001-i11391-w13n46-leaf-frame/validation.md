# Offline validation

- Initial `make doctor verify`: passed; analysis ready, exact rebuild not ready.
- Packet `python3 research/work-items/RE-001-i11391-w13n46-leaf-frame/replay.py`:
  passed paired Rust object builds, full-extent target comparisons, retained
  negative holdout, eight byte/extent corruption controls, compiled semantic
  constant mutation, focused FDE/CIE/relocation checks and four passing Rust tests
  (two tests under each of the two flag settings).
- Two isolated-root replays: passed, identical candidate bytes; `isolation.json`.
- `make reproduce`: passed, as recorded in `repository-checks.log`.
- `make catalogue-check`: FAILED on stale shared
  `research/catalogue/byte-coverage.json`. No shared catalogue edits made.
- Full unsharded tests intentionally omitted per assignment. No hosted CI,
  target execution, runtime equivalence or node-wide flag conclusion claimed.

- Final `make verify`: passed, including the new packet manifest.
- `git diff --check`: passed. No LFS filter applies to any packet file.
