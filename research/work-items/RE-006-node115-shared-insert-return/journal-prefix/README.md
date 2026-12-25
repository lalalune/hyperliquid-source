# RE-006 #3915 — shared insert carry and journal

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ff75b3057bd9a82ee95413467c1af7b34308375a. Independent MIT Rust
in src/node115-priority-three/insert-return/src/{lib,journal}.rs.

## Reproduce

From repository root with assertions enabled run
`bash research/work-items/RE-006-node115-shared-insert-return/journal-prefix/run.sh`.
offline.log includes tool versions, lock and source hashes, both FDE pairs,
ELF VA instructions and fixture digest. Only reconstructed Rust runs natively.

## Evidence

The four direct calls from 0x5911890 and 0x5911b30 pass a stack tag and
conditional index. The static evaluator follows 0x58df360 and 0x58df790
until entry+0x1c8, before slab allocation. Each takes a full qword tag
of one, unsigned index below length and first slot **qword** unequal to
two for a hit. The selected slot supplies its first pair to the new order,
its +0xf0 to journal +16 and its index to order +24. Otherwise level
+16/+24 supplies the first pair. The two strides at entry+0x17f are
0x2b8 and 0x2c8. Journal length advances after copying, before link stores.
On carry from adding order +224 to *R8 the indirect diagnostic is stubbed
to return, after which the sum saturates.

## Implementation and comparison

Previously only the slab return plan was available in this crate. prepare
now projects the total, both links and 77-byte prefix with no allocation.
The checker compares both record strides at nonzero vector length and
omits inactive journal +16 and order +24 on misses. The remaining record
tail is outside scope. Both synthetic copy and diagnostic hooks stand in
for external calls. Tests vary full-width tags, size, old total, slot
and bounds including noncanonical width probes. Two optimized archives
agree using equal basenames in separate directories. The initial differently
named archive comparison differed at byte 194. No compiled target match,
relocation normalization or registration claimed.

## Results and limitations

Eight tests and 1,152 static cases passed, including 108 hits and 384
overflow returns. Eight one-bit fixture corruptions failed comparison.
No journal growth, unwind, native runtime, complete ABI or gate claim.
Next check slab reuse and neighbor updates through both returns.
