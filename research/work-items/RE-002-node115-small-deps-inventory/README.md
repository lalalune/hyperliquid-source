# RE-002-node115-small-deps-inventory

Function inventory (denominator input) for two small dependencies of node 115, issue 11390.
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

Not covered here: rust-std (routed in RE-001-node115-rust-std-lead-routing), zstd (tag split zstandard vs native-libraries is open), other native libraries.
