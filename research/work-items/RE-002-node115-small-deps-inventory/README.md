# RE-002-node115-small-deps-inventory

Function inventory (denominator input) for the small dependencies and the native-library block of node 115, issue 11390.
Observation only: no window is added or changed by this packet; it counts what the registry already holds.

Command: `python3 research/work-items/RE-002-node115-small-deps-inventory/inventory.py verify` (output in offline.log).

## compiler-builtins
- Block `0x63efd60..0x63f09d0` of .text: every unwind-table function whose start lies in it (17) plus the FDE-less
  `__popcountdi2` body at `0x63f0960` (98 B): 18 functions, 3,003 B.
- All 18 are covered by a window of exactly that extent tagged `compiler-builtins` (already registered, shards dep-other.json and dep-crt-objects.json).
- The block is bounded by windows of another dependency: jemalloc link thunk `0x63efd50` before, CRT `0x63f09d0` after.
  No window tagged `compiler-builtins` lies outside the block.
- Inference: compiler-builtins contributes 18 out-of-line functions to #115 and all are compared. Other compiler-builtins
  routines that rustc lowers inline (or that were not linked) have no body to count.

## socket2
- The two keepalive helpers `0x5c68520` (socket2 0.5.7) and `0x5c68610` (socket2 0.4.10), 227 B each, are registered with dependency
  `socket2` (assignment through callers: RE-002-node115-socket2-version-callers).
- The only functions that reference a socket2 panic Location are hyper code with socket2 inlined: `0x2e6ba40` (hyper 0.14.29 AddrIncoming,
  `sockref.rs:89`, unregistered on 2026-12-23, hyper's, not socket2's) and `0x2e7db50` (hyper fork connector, registered on 2026-12-23 as node115-hyper-read-2e7db50).
- Inference: socket2 has 2 out-of-line bodies, both compared. A socket2 function without a panic Location and without a call to these
  helpers would not be seen by this scan (unknown, none known).

## zstd (zstd-sys 2.0.13+zstd.1.5.6)
- Block `0x620dd50..0x62e5072` of .text, after the snappy/rocksdb tail (`node115-rocksdb-link-620dd30`) and before lz4
  (`node115-native-w2-1054`): 485 unwind-table functions whose start lies in the block, plus two FDE-less bodies
  `0x62e4700..0x62e4b7d` and `0x62e4b7d..0x62e5072` (no FDE starts inside them; their windows `node115-zstd-A`/`-B` were
  rebuilt from `lib/decompress/huf_decompress_amd64.S`, see RE-002-node115-dependency-windows/zstd-REPORT.json): 487 functions, 877,557 B.
- All 487 are covered by a window of exactly that extent tagged `native-libraries` (already registered). The 487 windows are
  the only windows in the block. The 445 gaps between them (3,885 B) are all alignment padding (int3 / nop bytes).
- Tag: the two HUF windows carried dependency `zstandard` until 2026-12-23 while the other 485 zstd windows carried
  `native-libraries`; commit 67918664ba retagged the two, so zstd counts under `native-libraries` with the other C libraries.
- Inference: zstd-sys contributes 487 out-of-line functions to #115 and all are compared. rocksdb's own ZSTD wrappers
  (`rocksdb::ZSTDStreaming*`, near `0x5f014f0` and `0x61c1a20`) are rocksdb code and are not counted here; the Rust `zstd`/`zstd-safe`
  crates are vendored-crates.
- Data referenced by zstd code (zstd.data_refs in inventory.json, 2026-12-24): a capstone sweep of the 487 function extents collects every
  RIP-relative operand target and checks it against all data windows. Every target in a file-backed section is inside a data window
  (.rodata and .data.rel.ro, counts in offline.log); the rest point to .bss (4 zstd objects, no file bytes), .got and .text.
  The windows come from RE-001-node115-zstd-rodata, RE-002-node115-zstd-pointer-tables, RE-002-node115-zstd-merged-pools and
  earlier shared pools. Data reached only through pointers stored in data (not by a RIP-relative operand) is not counted here.

## Native-library block (all C/C++/asm libraries linked before compiler-builtins)
- Block `0x5d0ed60..0x63efd60` of .text: 12,328 unwind-table starts and 12,341 windows (7,134,497 B), all tagged `native-libraries`
  (component `foundation`, already registered). Every unwind-table start is the start of a window; the other 13 windows are FDE-less
  assembly bodies (the two zstd HUF bodies and 11 blake3 SIMD bodies from `0x633a680`). No two windows overlap.
- By the crate named in each window label: librocksdb-sys 10,221 windows 5,053,719 B; zstd-sys 487 / 877,557; tikv-jemalloc-sys 1,165 / 675,903;
  blst 268 / 118,859; secp256k1-sys 103 / 118,532; lz4-sys 26 / 113,330; bzip2-sys 21 / 67,663; blake3 11 / 60,507; libz-sys 35 / 47,230;
  sha3-asm 4 / 1,197 (labels `BLST`, `libbzip2`, `Zstandard` are counted under blst, bzip2-sys, zstd-sys).
- The 10,444 gaps between windows: 10,443 (78,118 B) are alignment padding. The only other gap, `0x633a4d2..0x633a680` (430 B), holds the
  sha3-asm data that follows `KECCAK_ASM_SHA3_squeeze` in .text (eight zero quadwords, the 24 `iotas` round constants at `0x633a540`, the
  CRYPTOGAMS identification string). Its bytes equal `RE-002-node115-keccak-native-link/linked-text.bin` at `0x633a4d2..0x633a64d`, padding after.
- native-libraries windows outside the block: the CRT objects (`0x1419300` x5, `0x63f09d0`, `0x63f09f0`) and bzip2-sys `bz_internal_error` at `0x161dcf0`.
- Retag in the same commit: the six secp256k1-sys Rust-side windows at `0x5c4e3a0..0x5c4e5d8` (RE-002-node115-secp-rust-callbacks) carried
  `native-libraries`. The four `rustsecp256k1_v0_1{0_0,1}_default_{error,illegal}_callback_fn` bodies are Rust code of the published
  secp256k1-sys crate and now carry `vendored-crates`; the two 19-byte `<&T as core::fmt::Display>::fmt` instances now carry `rust-core`,
  as the other seven 19-byte instances of that function do. Components (evm) and comparisons are unchanged.
- Inference: every out-of-line function the native libraries contribute that has an unwind record, plus the 13 known FDE-less bodies,
  has a window, and nothing else in the block is unaccounted. This counts windows; it does not re-check their comparisons. An FDE-less
  native function inside a window would not be seen here (none known).
- Data referenced by native code (native_block.data_refs_by_label_crate, 2026-12-25): the same capstone sweep over every window in the
  block, grouped by the crate its label names. Observation (offline.log): every RIP-relative target in .rodata, .data.rel.ro and .data
  is inside a data window for blake3, blst, bzip2-sys, libz-sys, lz4-sys, secp256k1-sys, sha3-asm and zstd-sys. The one exception,
  bzip2 0x987ffc, is the loop-end sentinel (incs - 4) named in RE-002-node115-bzip2-data/records.json; nothing is read there.
  Open: librocksdb-sys (449 uncovered targets: .rodata 195, .data.rel.ro 249, .data 5) and tikv-jemalloc-sys (110: .rodata 39,
  .data.rel.ro 14, .data 57). For those two, verify only checks that the uncovered set does not grow, so new data windows elsewhere do
  not make this packet stale. Data reached only through pointers stored in data is not counted.

Not covered here: rust-std (routed in RE-001-node115-rust-std-lead-routing).
