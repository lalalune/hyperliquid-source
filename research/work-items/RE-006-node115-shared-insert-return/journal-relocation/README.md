# RE-006 #3915 — journal relocation before slab mutation

Orderbook, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f7768fd3722ecbbfcf32e0e65ddd9dfebe3fd58f. Independent MIT Rust
in src/node115-priority-three/insert-return/src/journal.rs.

## Reproduce

From the root run
`bash research/work-items/RE-006-node115-shared-insert-return/journal-relocation/run.sh`
with assertions enabled. offline.log records source and input hashes,
versions, raw ELF VA instructions, file offsets and FDE extents. The build
directory is redacted. Only locally compiled Rust runs natively.

## Evidence

At 0x58df4d9 the first insert calls through 0x64e5a28 to 0x59630a0.
At 0x58df909 its twin uses 0x64e4f88 to reach 0x5962310.
Both relative relocations are checked against the authenticated ELF.
Both helpers select at least four records or twice the old capacity,
pass alignment 8 to 0x5963650 and install the returned pointer and new
capacity on success. Strides are 696 and 712 respectively. The reloads
at 0x58df4e6 and 0x58df916 precede a full-stride copy and length increment.
These calls precede slab allocation. See journal-prefix for the earlier
record stores and caller sites.

## Implementation and comparison

Previously prepare projected one prefix without writing journal storage.
Prepared::relocate_journal now moves prior records and appends the defined
fields into caller-provided storage for a representable full journal.
The replay follows both insert FDEs to normal return with two live rows
and both spare and full slab capacity. It hooks allocation with a disjoint
destination and uses the journal-prefix copy hook. For each book it
crosses lengths 0,1,2,3,4,7 with four carries and three quantities.
The checker compares stride, capacity, length, destination offset, total,
all prior bytes and 77 prefix bytes excluding the inactive successor ID
on misses. The original allocation is also checked unchanged.

## Results and limitations

288/288 returns agreed with 223 distinct PCs per book. Thirty-two bit flips
were rejected. Eleven Rust tests passed and two optimized builds agreed.
No compiled target identity, normalization, registry or gate claim.
New record bytes after offset 76 are outside this projection. Allocation
failure, unwinding and whole-ELF identity remain
open. Next check the state visible on entry to the allocation error path.

For the 144 simultaneous moves the replay also follows the slab helper
documented in slab-relocation. It verifies that the new journal pointer
and incremented length are visible at the second allocator call, the old
slab stays unchanged and the order copy targets the replacement. The Rust
comparison here remains the journal projection. The separate slab-relocation
and journal-prefix replays passed again with 450 and 1,152 cases respectively.
