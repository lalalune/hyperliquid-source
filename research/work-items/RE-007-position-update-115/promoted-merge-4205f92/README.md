# RE-007 #3916 risk | Merge a ring into a promoted destination

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a86f01053aaeb047ccd892a695d1f098404b3ace could produce a tree but
could only initiate a physical merge on two rings. New Storage::combine_ring
in src/node115-position-transition/src/physical.rs accepts a prior output.
Tests in tests/physical.rs cover two successive calls and an empty source.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/promoted-merge-4205f92/replay.sh`
from repository root. [Offline log](offline.log) records versions, hashes,
FDEs, raw bytes, test and comparison results. Existing locked dependencies.
Only reconstructed Rust and offline static analyses run.

## Evidence

ELF text offsets equal VA minus 4096. The nonempty tree branch in
0x4205f50 calls 0x39256a0 at 0x4205f92 with root and height. Recursive
first-child and right-child calls at 0x39256da and 0x39257d0, separator
copy at 0x3925857 and leaf key copy at 0x3925999 preserve traversal order.
0x420610d takes the next snapshot entry. After removal from the ring at
0x42061db the hit path calls 0x448b9d0 and writes via 0x3cd9410 before
testing the old and new sizes. Residual rows also enter 0x3cd9410.

Inside lookup, 0x3cd25ec tests overflow after negating the representation
word. SETB after CMP at 0x3cd25ef gates conversion for trees below 32
rows before any equality check. 0x3cd2689 calls 0x3db0ea0 which reserves
72 times the remaining count, calls 0x390eca0 at 0x3db0fb6, and loads
the key at 0x3db0fd4. 0x3cd26e3 installs capacity, pointer, zero head
and length. For live unique keys a nonempty source guarantees a write.
Converting before the first pass preserves order and dimensions. Empty
source means no write, even below 32. Larger trees only queue shared
rows, preserving report order and deferring residual insertions until
all occupied writes finish.

## Comparison and limitations

Change types: non-ui
Test results: 36 locked tests per profile. Two probe builds each matched
1375475/1375475 unmasked output bytes in 132 cases. Includes 2348 shared
keys (180 internal), 4620 residuals and 20 final rings. Three corruptions
change the conversion threshold, report order and first adjustment load.

Proof of change: the caller now accepts a promoted output in the next
merge, including conversion back to a ring and subsequent promotion.
compare.py reuses tree-consume's decoded traversal, occupied-merge's
count CFG, tree-root's occupied stores and physical-merge's residual
trace with an initial image parameter. It models removal by dictionary
pop, arithmetic by widened integers per position-merge-448b9d0 and ring
packing by sorted order. The comparison includes keyed overflow reports,
full rebased tree images or ring dimensions, active count and live rows.
Successful zero-filled allocations, returning diagnostics, valid live
tags 0/1 and sorted unique inputs assumed. No physical clone comparison,
allocator internals, compiled placement, new registration or gate claimed.
Next resolve removal and rebalancing in 0x3ce5cf0 for tree sources.
