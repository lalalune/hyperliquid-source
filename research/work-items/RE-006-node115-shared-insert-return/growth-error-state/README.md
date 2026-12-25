# RE-006 #3915 — partial insertion state at the growth error call

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 730915c8e21c5ededd5584f53af67bdcf1b95f55. MIT Rust in
src/node115-priority-three/insert-return/src/journal.rs.

## Reproduce

Run `bash research/work-items/RE-006-node115-shared-insert-return/growth-error-state/run.sh`
from the repository root with Python assertions enabled. offline.log contains
the toolchain, source and fixture hashes, caller sites, ELF VAs, FDE ranges,
file offsets and selected raw instructions. Build root and trailing spaces
removed. Only independently compiled Rust runs natively.

## Evidence

The callers at 0x59119d1 and 0x5911a3f enter 0x58df360. The sites at
0x5911c71 and 0x5911cdf enter 0x58df790. The shared insert first writes
the running total (0x58df3ac or 0x58df439 in A, see journal-prefix).
The journal call at 0x58df4d9 or 0x58df909 precedes both the order link
stores and slab counter increment. At 0x58df587 or 0x58df9b7 the slab
growth sees the incremented counter and committed journal. All three
growth helpers test a dword result against one and forward the next two
words to slot 0x64df498, relocated to 0x141e264.

## Implementation and comparison

Previously the two relocation methods covered success only. The new
Prepared::growth_error_state projects the total, journal and order plus
the slab header at the error call. Both inputs start full with two live
slab rows. The static evaluator follows the allocation wrappers at
0x5963650 and 0x43bd550. Null replies at 0x6355830 (fresh) or 0x635a7a0
(resize) produce tag one, alignment eight and requested bytes. In the second case the
first move succeeds with disjoint storage. Copy and returning overflow
diagnostics use the journal-prefix hooks. Four journal lengths, four
carries, three counters and three totals cover each failure in each book.
The replay checks the forwarded arguments, stable level and row bytes,
pointer selection, prior journal bytes, order, header and 77 defined
prefix bytes. Inactive successor payload words on misses are excluded.

## Results and limits

576/576 stops agreed, 272 distinct PCs per twin. All 44 single-bit
controls rejected. Twelve Rust tests passed and two optimized archives
agreed. No native allocation, handler execution, unwind, compiled target
comparison, masks, registry or full gate claim. Next check the
size limit branch and the distinct error dispatch on zero alignment.

All four sibling replays passed again with the new source (journal-prefix,
neighbor-splice, slab-relocation, journal-relocation). The base catalogue
check failed on research/catalogue/components.json. Comparing the two
committed components.json files at the base shows dex-registry differs
on implementation_paths. No catalogue input or generated file changed.
