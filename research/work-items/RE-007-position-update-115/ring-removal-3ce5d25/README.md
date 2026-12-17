# RE-007 #3916 removal and shared positions on wrapped rings

Linux x86-64 node #115 risk
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 27fb10aade423b46eadfbfb52e7bb71ce2608eaa supported snapshots but
only logical map removal. Independent MIT Rust in
src/node115-position-transition/src/{ring,ring_merge}.rs adds unsigned
search, destructive removal and first-pass merging for sorted unique rings.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/ring-removal-3ce5d25/replay.sh`.
The [offline log](offline.log) records hashes, toolchain, raw instructions,
relocation, FDEs, locked Cargo tests and controls. No dependency changes.
Only reconstructed Rust and offline analysis run.

## Evidence

ELF VAs, file offset VA minus 4096. FDE [4205f50,42065c8) calls
0x3ce5cf0 at 0x42061db before occupied writeback. See sibling
occupied-merge-42061e0 for the count and arithmetic connection.

* [3ce5cf0,3ce5fe9) selects ring at 0x3ce5d0c and calls [455cb20,455cc3c).
  The wrapped pivot is slot zero. Equality returns first segment length
  at 0x455cc26. Larger queries enter the wrapped segment, smaller ones
  use the first. CMOVA at 0x455cb94 and 0x455cc04 compares unsigned keys.
  RAX 1 means miss with insertion index in RDX. A miss writes only tag 2.
* A hit saves the 64-byte payload at 72*((head+index) mod cap)+8.
  R8 becomes len + ~index. JAE at 0x3ce5db4 takes the prefix path
  on equality, advances head and shifts the prefix forward. Otherwise
  the suffix moves back. The call at 0x3ce5deb passes capacity, base,
  source index, destination index and count. Length falls before the
  tag test at 0x3ce5df7. Conversion at 0x3ce5e41 requires the tree
  sentinel and remaining length below 32, so ring hits bypass it.
* [45729b0,4572c85) is already in node115-w20-unattributed-b-45729b0.
  The direct call and relocation 0x64df568 connect its wrapped copies
  to these rows and memmove@GLIBC_2.2.5. Shared use remains possible.

## Comparison and limits

check.py propagates synthetic values through Capstone-decoded integer
operations and branches for search, hit address and shift selection,
the copy helper and length decrement. It models overlap-safe memmove
with word labels, skips frame saves and payload staging, and compares
removed size at the decoded slot, search index, head, length and all
surviving key/size pairs. Assumes the normal ABI and valid dimensions.
No execution of target code. probe.rs covers every shape through capacity
9 with spaced keys around bit 63, intervening misses and both u64 bounds.
3,303 cases passed (1,155 hits, 2,148 misses). Log includes move site
counts and first failures for wrong tie direction and midpoint equality.
20 tests per profile include wrapped shared updates and tag consumption.

The Rust first pass assumes occupied destination replacement preserves
storage, diagnostics return and rows have unique sorted keys. No tree,
promotion, residual insertion, malformed container, compiled comparison,
normalization, two-build identity, new window or full gate claimed.
Next resolve vacant insertion shifts and promotion at 0x3cd9410.
