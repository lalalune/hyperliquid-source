# RE-002 node 115: Rust sysroot provenance of alloc (and core, std) panic locations

Static check of Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
for issue 11390 (lead task: versions, features and licences of the alloc dependency). It covers the toolchain and
source version, not the per-function byte gate: 916 of the 1,793 alloc work-list functions are compared on
2026-12-19 and the rest stay with the parts.

### Observations (all in [offline.log](offline.log), [summary.json](summary.json), [library-locations.tsv](library-locations.tsv))

- One rustc commit only: every `/rustc/<hash>/` path in the binary (110 strings) names
  `59807616e1fa2540724bfbac14d7976d7e4a3860`, which is what `rustc +1.95.0 -vV` reports (rustc 1.95.0, 2026-04-14).
- `.comment` holds `rustc version 1.95.0 (59807616e 2026-04-14)` and `Linker: LLD 22.1.2 (/checkout/src/llvm-project/llvm 1cb4e383...)`,
  plus `GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` and `clang version 22.1.0-rc2` from the native parts.
- 1,209 panic `Location` records (24 bytes: file pointer through a RELATIVE relocation, length, line, column) point at
  `/rustc/<hash>/library/{alloc,core,std}/...`: alloc 418 (68 distinct file:line:col, 15 files), core 385 (134, 39 files),
  std 406 (159, 56 files).
- Against rust-src 1.95.0 (installed with `rustup component add rust-src --toolchain 1.95.0`), every one resolves:
  all 418 alloc records land on the first character of `unwrap(`, `expect(`, `assert!`, `panic!`, `unreachable!`,
  `split_at(` or an index `[` (tier panic-site). Core 147 + 238 and std 326 + 80 are panic-site or a second tier
  (a call of a track_caller function, a macro call, an index expression starting at its base, or an arithmetic expression).
  No record is past the end of a line, on blank space or unclassified.
- Control: the same column one line up or down lands in either tier for alloc 141 / 83 of 418, core 39 / 126 of 385,
  std 17 / 30 of 406. The test requires every real record to resolve and each control to stay under half.
- `library/{alloc,core,std}/Cargo.toml` in rust-src 1.95.0 all say `license = "MIT OR Apache-2.0"`. Source file digests
  for every file named by a record are in summary.json.

### Inferences

- The alloc, core and std code in node 115 comes from the published Rust 1.95.0 standard library sources (same commit,
  same line and column numbers). The `/rustc/<hash>/` remap prefix and the `/checkout/` LLD path are the ones used by the
  official rust-lang release builds; a local `-Zbuild-std` build would normally carry local paths. This agrees with the
  toolchain identity used throughout the registry; it does not by itself exclude a rebuild that remaps paths the same way.
- `panic_immediate_abort` is not in effect: alloc keeps 418 Location records and their panic calls.
- `core/src/iter/adapters/enumerate.rs:82:9 self.count += 1` (and lines 95, 96, 120, 141) are overflow checks inside
  `Enumerate`, which carries `rustc_inherit_overflow_checks`. Their presence means the crates that instantiate it were
  built with overflow checks on. This corroborates the `overflow-checks = true` setting already used by the foundation
  harnesses (RE-001-i3906-foundation-core-logic-wave1); it does not say which crates.
- `optimize_for_size` is off for core, and therefore for alloc. In rust-src 1.95.0,
  `core/src/slice/sort/stable/mod.rs` compiles `quicksort` and `drift` only under
  `not(any(feature = "optimize_for_size", target_pointer_width = "16"))`, and node 115 holds 26 Location records in
  `stable/quicksort.rs`. The feature is crate-level, so it was off when the linked core was compiled. `alloc/Cargo.toml`
  has `optimize_for_size = ["core/optimize_for_size"]` (std forwards to both), so with Cargo feature unification alloc
  with the feature would have turned it on in core. tiny.rs (the size-optimized sort) has no Location record, but
  that alone would prove nothing, because it may simply have no panic site.
- Licence of the alloc dependency: MIT OR Apache-2.0 (also core and std).

### Unknowns

- The second tier is a lexical rule. It is reported with its own shifted-line control and is weaker than the alloc tier.

### Reproduce

    python3 research/work-items/RE-002-node115-alloc-sysroot-provenance/provenance.py --check
    python3 tools/run_tests.py --only tests/test_alloc_sysroot_provenance_115.py

Without rust-src 1.95.0 the check recomputes the binary side (hashes, .comment, every Location record and its file,
line, column) and compares it with the committed files; with rust-src it also recomputes the source checks,
controls, licences and digests. Only static reads of `artifacts/node/115/hl-node`; nothing is executed.
