# RE-006 #3915 — neighbor splice through the shared insert returns

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6da0102d7acfb07e405090dde3ac35a548e8dd41. Independent MIT Rust
in src/node115-priority-three/insert-return/src/{lib,splice}.rs.

## Reproduce

From repository root with assertions on run
`bash research/work-items/RE-006-node115-shared-insert-return/neighbor-splice/run.sh`.
The replay imports ../journal-prefix/replay.py for the static evaluator,
memory and copy/return hooks. offline.log records versions, source hashes,
FDE hashes, fixture digest and the remaining instructions after the cut
in ../journal-prefix/offline.log. Only the Rust reconstruction runs natively.

## Evidence

Each of the two entries at ELF VAs 0x58df360 and 0x58df790 is evaluated
from entry through ret for ordinary append with spare capacity and reuse.
See journal-prefix for the four caller sites. At 0x58df55e the saved
head is compared with length. Append advances both, while 0x58df620
checks the vacant **dword** and 0x58df631 installs the free link before
the 272-byte copy. The hit at 0x58df5e4 sets the successor's previous link,
otherwise 0x58df64f updates the level tail. The previous tag test at
0x58df5f4 or 0x58df660 selects a predecessor's next link or the level head.
The final quantity and count saturate at level +112 and +120. The old
head reaches RAX. The twin has the same relative sites on these paths.

## Implementation and comparison

Before this change prepare stopped before allocation and plan_insert
predicted header fields alone. insert joins both with the slot write,
neighbor links and aggregate updates. Synthetic inputs use zero or two
occupied rows, optional free head, six carry pairs and unsigned boundary
values for amount, totals and counters. Each comparison checks RAX,
the header excluding storage pointer (separately checked stable), total,
128 level bytes, all four rows and the defined journal prefix and stride.
Absent next payload and absent journal successor ID are unspecified and
excluded. The copy routine and returning overflow diagnostic are stubs.
Local None on growth or invalid neighbors makes no native panic claim.

## Results and limitations

Nine tests and 1,296 full normal returns passed. Each FDE visited 200
distinct instruction addresses across 648 cases with 432 diagnostic calls.
Eleven single-bit changes including both neighbor links were rejected.
Two optimized archives agree. No compiled target comparison, relocation
mask, registration or gate requested. No allocator, unwind, whole ELF
or full journal claim. Next validate the growth handoff and reloaded
storage pointer when length equals capacity.
