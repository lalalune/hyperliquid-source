# RE-007 #3916 two-pass position union

Risk, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ae45b74d7262c6fb0849b62fbcc8b682319a943f exposes occupied writeback
for one row. New independent MIT Rust in
src/node115-position-transition/src/collection.rs consumes two logical
collections and returns combined rows and count.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/two-pass-positions-4205f50/replay.sh`
from root. [Offline log](offline.log) includes tools, hashes, FDEs, raw
bytes, transfer labels, locked Cargo dev/release tests and negative controls.
Existing lockfile, no new crate dependencies. Only reconstructed Rust runs.

## Evidence

ELF VAs. FDE [0x4205f50,0x42065c8), normal path through RET at 0x4206572.
RBX holds destination, R15 source, saved RDI output. The first iterator
visits a separate representation of the destination. For a valid occupied
snapshot, keyed replacements leave the remaining traversal unchanged.

* 0x42061db calls 0x3ce5cf0 with source and pointer to the copied key.
  In its ring path 0x455cb20 uses unsigned ordering (CMOVA 0x455cc04)
  and returns zero for equality. A hit reads the wrapped 72-byte entry,
  shifts via 0x45729b0, decrements length at 0x3ce5df3 and forwards the
  removed row. A miss returns tag 2. See sibling occupied-merge-42061e0
  for the first write and count branches.
* 0x42062c6 reads only the source's first four words. The second iterator
  draws from the remaining entries. 0x42063a2 reads a ring key at 72*i,
  0x4206422 reads a tree key at 0x2c8+8*i and row at 64*i. Both test
  dword 2 for termination. The two straight-line load paths converge at
  0x4206480. RDX carries the key and RCX the unmerged row to 0x3cd9410
  at 0x42064cc. transfer.py follows the decoded register and stack moves
  with 72 distinct byte labels per path, including size in R12.
* Ring insertion evidence includes lookup 0x3cd271e, vacant record at
  0x3cd27ec/293c, key and row staging at 0x3cd9528, call 0x3cd956e,
  length increment and 72-byte copy at 0x45469c6. After the write, zero
  size skips the counter only. Nonzero size increments with saturation
  at 0x42064da. 0x4206546 copies destination words 0..39 to output.

## Comparison and limitations

16 tests per profile. Both transfer paths preserved all 72 labels and
the Rust fixture retained those bytes. A shifted tail load broke the
last eight labels. Retaining a shared source key failed two tests and
changing the size predicate failed one. Saturation fixtures intentionally
use inconsistent counts to distinguish visit orders.

BTreeMap models valid unique entries in ascending unsigned order. This
assumes equivalent ordered tree traversal and successful container helpers.
No claim for malformed entries, allocator behavior, conversion thresholds,
tree rebalancing, cleanup, unwinding, or physical layout. No normalization,
compiled comparison, two-build identity or full gate requested. Next trace
0x45802d0 snapshot construction and validate order across wrapped storage.
