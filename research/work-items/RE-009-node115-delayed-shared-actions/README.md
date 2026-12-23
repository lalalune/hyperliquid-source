# RE-009 · #11359 · Delayed actions and the shared P visitor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At 0x3714e60 the first word of the 240-byte field in each delayed
record selects a child. Subtracting 0x86 emits indices 0 through 91.
Borrow selects index 20. All 134 low inputs point to descriptor
0x6469468 at offset zero, which visits the P value at 0x4719570.
The child at 92 receives the logical index on each visit. Supplying an
explicit outer index 20 would put 0x9a into P, outside its table.
The compact reader rejects that input and the invalid inner word 0x61.

## Offline comparison

Run `python3 -B research/work-items/RE-009-node115-delayed-shared-actions/replay.py`.
The interpreter reads the target as data. It records every handoff and
compares ten single and mixed collector trees and their digests. Four
unit indices (0, 5, 64, 72) emit empty branches. Repeated indices share
a branch while the tag leaf preserves encounter order. The Rust tests
also compare child 20 against all 119 historical P examples and 894
cases from nine subsequent VTG packets. This exercises the shared P
projection independently of the ten outer collector examples.

The three map visitors 0x3c5be70, 0x3c57ad0 and 0x3c68540 traverse a
40-byte schedule row or one of two 32-byte address rows. Their tree
iterators use different column offsets, recorded in `oracle.json`. The
replay checks 720 ring inputs and 12 tree inputs. The reader compares
the eight combinations of ring and leaf layouts with the existing
multi-action fixture. Truncated trees, inconsistent counts and repeated
keys must each invalidate slot 41.

`offline.log` includes the two prior failures and the Linux test runs.
This adds five supported action indices to the earlier nine. The
dispatch table alone establishes no remaining payload semantics.
The full checkpoint, native state root and executable remain open.
