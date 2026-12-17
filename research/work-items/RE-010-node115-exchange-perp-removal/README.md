# RE-010 · Deferred perpetual maker removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How do the two lists from the [sweep](../RE-010-node115-exchange-perp-sweep/)
drive ordinary linked-order removal? Code in
`src/exchange/src/perp_removal.rs` uses the existing book, slab and
[order relations](../RE-006-book-peer-links-115/) implementations.
Tests in `src/exchange/tests/trading.rs` follow a maker through its
last fill and removal, check postorder cancellation, and reject a
synthetic cyclic child list.

## Observations

At 0x23edc0c inside 0x23ebea0 the first vector begins at stack +0x6f8
and its end is computed with stride 32. 0x22bc320 collects its first
words and orders the IDs. The loop uses the original vector order.
For every status 0x23edcf9 calls 0x23e4340 with the full set. After
the slab and owner checks, 0x23e46ab reads the peer option relative to
slot +0x20. A peer present in the set is protected. Otherwise the caller
clears the link through 0x23d4140 and requests recursive peer cancellation
with code 11. 0x23edcfe then reads the status byte at row +28.

| Input status | Direct 0x23ce3e0 call at 0x23edc8e |
|---|---|
| 0 | Code 1 |
| 1 | Skipped |
| 2 | Code 5 |

Next, 0x23edd18 takes the second vector from stack +0x728, stride 40.
0x23edd7c calls 0x23cdb30 with the code from row +32. This path
snapshots the child vector at slot +0x58/+0x60, recurses in stored
order with that code at 0x23cdee2 and calls 0x23ce3e0 last. Related
[cancel routing](../RE-010-cancel-routing-115/) uses the same callees.

0x23ce3e0 clears surviving children's parent tags at 0x23ceed2.
0x23ce773 calls 0x23d4140 to clear both peer links. At 0x23cef13 the
parent tag is cleared. 0x23cf900 and 0x23d0322..0x23d0363 compact
the parent's child IDs. The direct path leaves children live.
For an ordinary order the user map removal at 0x23cf295 returns tag
3, followed by the OID index removal and signed price lookup. The
unlink at 0x23cf98e..0x23cfcba makes the slab slot vacant and emits
a 696-byte row with tags 2 and 3. Defined price, asset, ID, owner
and side occupy offsets 32..76 inclusive. It subtracts remaining
lots from book and level, decrements level count and repairs both
links. Absent head and tail dispatch 0x2dcb770 for empty-level removal.
The reused Rust unlink is also supported by the separate
[level-removal evidence](../RE-006-node115-book-level-removal/).

## Reproduce and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-removal/verify.py`.
The static replay starts at 0x23edc0c and stops at 0x23edd86. It follows
1,037 passes including multiple levels and owners, both sides, missing
IDs on repeat visits, protected peers, duplicate children and nested
cancellations. There are 4,248 removals, including 1,027 with code 11.
It compares the ordered removal codes and initialized level record
fields, book size, level presence, totals, counts, surviving FIFO links
and all remaining parent, child and peer links. Inactive fields and
padding are excluded. Raw inputs and outputs stay in ignored
work/exchange115/perp-removal. No captured process ran.

Records include 20 detected mutations. A further change at 0x23d4478
from 0 to 1 on case 6 leaves the final projection unchanged. The first
clear targets the peer that is subsequently removed. The final book
does not prove that intermediate write. The test of 0x23d447e instead
checks the branch guarding the second clear.

The interpreter supplies allocation, copy, map lookups and erasure,
the small sorted set's leaf storage, level preparation, logging and
empty-level deletion. It resumes each successful removal at the
epilogue from 0x23cfcba. It excludes trigger storage, account updates,
the subsequent status event, allocator internals and rollback.
It assumes owner-consistent internal status rows and acyclic lists.
Cycle rejection is a Rust corruption guard. No end-to-end acceptance
claim follows from this comparison.
