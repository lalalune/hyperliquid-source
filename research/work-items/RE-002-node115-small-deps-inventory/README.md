# RE-002-node115-small-deps-inventory

Function inventory (denominator input) for three small dependencies of node 115, issue 11390.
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
  crates are vendored-crates. Data objects (zstd tables in .rodata) are not inventoried here (open).

Not covered here: rust-std (routed in RE-001-node115-rust-std-lead-routing), other native libraries.
