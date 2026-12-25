# RE-009 · #11359 · All 92 action indices in one slot 41 capture

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## What the comparison covers

The target selects the action through 0x3714e60. A queue containing
every logical action in order, and then the same actions in reverse,
populates all 93 children including tag child 92. Four unit choices
produce empty branches. The fixture uses a valid low word for index
20. Nine original projections are checked individually against the
target and the other 83 use recorded input prefixes and allocations
from the related delayed-action packets. The source table identifies
each input by packet and sample number.

The full slot replay calls initializer 0x3d263c0 and visitor
0x3d26420 in the offline interpreter. The schedule has three entries
with 39, zero and 53 records of 328 bytes. Its timestamp keys use
years 0, 1970 and 2000. The records vary the source width and optional
word. The two address maps have distinct keys, values and row layouts.
The last child uses the raw bits of negative zero. No network or
captured executable is started.

All eight ring/tree combinations of the schedule, amounts and dates
must agree for each queue. A capacity-four ring starts at row three,
while a tree has three rows in a single native node. The nested action
tree must equal the direct 92-action result. The two orderings give
different full slot digests. The Rust test checks both the complete
encoded tree and the digest for all 16 cases, plus 32 rejections on
one-byte truncations of the two nonempty queues.

## Reproduce

Run `python3 -B research/work-items/RE-009-node115-delayed-all-actions/replay.py`.
The original synthetic arena exhausted during the first joint replay.
This local replay uses a 16 MiB heap, resets its entire contents between
inputs and restores the interpreter bounds afterwards. Field endpoints,
queue bodies, backing buffers, FDE hashes, encoded results and digests
are in `oracle.json`.

The before run in `offline.log` uses the implementation at
`edaa3420aeab08843ed3f1f204f219134c59c9c8` with both the action 68
tests and the joint tests added. Its three failures all missed slot 41.
The after run uses `390d31cddf44dc67fca53ffcc6c9f9382c663d39` with
the joint tests added. These are synthetic slot projections. Other
slots, arbitrary inputs, a native persisted checkpoint and the
subsequent block replay require separate evidence.
