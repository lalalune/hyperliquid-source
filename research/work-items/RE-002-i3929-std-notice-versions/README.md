# RE-002 #3929 · Standard library notices at the versions #115 links (delivery area 5)

- Component ID: release delivery area 5 (source and licence closure); notices of the Rust standard library's third-party packages
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `3eb0fae87c3e9fddfb4404f048752e72b57ff099`; Rust 1.95.0, commit `59807616e1fa2540724bfbac14d7976d7e4a3860`
- Claim status: observation (versions in #115 and in the 1.95.0 `library/Cargo.lock`); the notice fix is implementation
- Scope included and excluded: the ten third-party packages in `RE-002-i3929-native-source-licenses/linked-std-packages.txt`. Vendored crates and bundled C sources are covered by that packet and by `collect-notices.sh`, not re-audited here.

## Question

The #3929 audit (area 5) records that `src/hl-node/collect-notices.sh` ships the `addr2line` 0.24.2 notice while 0.25.1 is linked.
Which version does #115 link, which versions does the Rust 1.95.0 standard library select for the other packages, and does the image
ship a notice for each at that version?

## Evidence

- #115 names its standard library build: 110 occurrences of `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/`. That is the
  `git_commit_hash` of `rust-src` in `channel-rust-1.95.0.toml`.
- #115 names five third-party crate directories under `/rust/deps/`: `addr2line-0.25.1`, `gimli-0.32.3`, `hashbrown-0.16.1`,
  `miniz_oxide-0.8.9`, `rustc-demangle-0.1.27`. No other `addr2line` version appears. `RE-002-node115-dep-rust-std-addr2line-proof`
  already resolves the three `addr2line-0.25.1` paths to ten `Location` records used by six FDEs.
- `library-1.95.0.Cargo.lock` (SHA-256 `24ee3436…84b4`) is `library/Cargo.lock` from `rust-src-1.95.0.tar.xz` (xz SHA-256
  `67b09138…e363`, equal to the channel manifest's `xz_hash`). It selects `addr2line` 0.25.1 with checksum `1b5d3073…8b4b`, which
  equals the crates.io index checksum and the SHA-256 of the downloaded crate. The other linked packages resolve to adler2 2.0.1,
  cfg-if 1.0.4, gimli 0.32.3, hashbrown 0.16.1, libc 0.2.178, memchr 2.7.6, miniz_oxide 0.8.9, object 0.37.3 and rustc-demangle 0.1.27.
  Each of the five versions visible in #115 equals the lock.
- The toolchain's `COPYRIGHT-library.html` has sections for cfg-if, gimli, hashbrown, libc and rustc-demangle at those versions.
  `COPYRIGHT.html` has adler2, memchr, miniz_oxide and object at those versions, but `addr2line` only at 0.21.0 and 0.24.2.
- The licence files of the 0.24.2 section and of the 0.25.1 crate are equal apart from leading and trailing whitespace. The terms do not
  change; the shipped notice named the wrong version.

## Implementation

- `src/hl-node/notices/addr2line-0.25.1/LICENSE-APACHE` and `LICENSE-MIT` are the files of the 0.25.1 crate, byte for byte
  (SHA-256 `a60eea81…59f2` and `e99d88d2…de40`).
- `collect-notices.sh` copies them to `rust/addr2line-0.25.1/` and no longer extracts the 0.24.2 section. The other four sections are unchanged.
- `tests/test_hl_node_notices_115.py` checks that no `addr2line` section from the toolchain is shipped and that the two files are copied.

## Reproduce

```sh
python3 research/work-items/RE-002-i3929-std-notice-versions/verify.py [--crate <addr2line-0.25.1.crate>]
python3 -m pytest -q tests/test_hl_node_notices_115.py
```

`verify.py` reads the pinned binary, the committed lock, the collector and the notice files. With `--crate` it also compares the
licence files with the crate archive. With a Rust 1.95.0 toolchain installed it re-derives the `COPYRIGHT*.html` observations.
Six controls must be rejected: lock set to addr2line 0.24.2, collector naming addr2line 0.24.2 or memchr 2.7.5, binary path
`gimli-0.31.1`, a changed rustc commit, and a missing notice directory. The collector as it was before this change is rejected
(`offline.log`). The crate and `rust-src` were downloaded from crates.io and static.rust-lang.org; nothing contacted a Hyperliquid network.

## Results and limitations

- 10 of 10 linked standard library packages have a notice at the version the 1.95.0 lock selects; the 5 with a version in #115 agree.
- Versions of adler2, cfg-if, libc, memchr and object are not printed in #115; they rest on the lock of the toolchain the binary names.
- `compiler_builtins` still has no separate notice (unchanged limit of `RE-002-i3929-native-source-licenses`).
- The collector found 44 linked vendored packages in today's `src/hl-node` tree (25 when that packet was written), each with a licence file.
- No progress gate is requested. Area 5 must be repeated when areas 2 and 3 add code.
