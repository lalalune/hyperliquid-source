# RE-006 #3915 orderbook — append through full-ring relocation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Independent Rust in
`src/node115-order-ring-growth/{lib,append}.rs`, same Cargo.lock. No new dependencies.

## Reproduce

From repo root run
`bash research/work-items/RE-006-node115-order-ring-growth/append-transition/run.sh`.
The script records source hashes, runs offline Cargo tests and the parent static
growth verifier, and builds an optimized Rust library and comparison driver.
Only reconstructed code and local analysis run. Tool versions and raw results
are in offline.log. No native target execution or whole-build comparison.

## Evidence

The four direct call VAs 0x5903fab/0x590bd0b and 0x5908216/0x590ff76
are from RE-006-node115-book-ring-append. Their destination FDEs
[0x5911890,0x5911b27) and [0x5911b30,0x5911dc7) are checked anew.
offline.log includes complete hashes and the ELF VA byte intervals at
owner+0x1dc..+0x244. Both patch the copy at stack +0x6c and +0x74 from
the argument, compare length (+0x48) to capacity (+0x30), and on equality
call via 0x64e27a8 with the descriptor at +0x30. The parent verifier binds
0x455df30 and 0x43bbe20 to the relocation and minimum capacity rules.
After reloading, both increment length and reduce old length plus head
by capacity once if needed. The stores at +0x232 onward write 8, 4 and
16 bytes. Thus the saved +0xf0 and +0xdc fields precede four surviving
copy bytes and the 12-byte argument. No trailing four-byte store occurs.
The caller supplies the post-call copy prefix explicitly.

## Implementation and comparison

Previously grow_full stopped before the write and its test supplied a whole
synthetic row. append now composes relocation and the partial write. Invalid
descriptors are local errors tested for no mutation. They imply no native
corruption handling. replay.py uses the existing static instruction evaluator
on both owners, with callees stubbed, independently of its Python specification.
All valid heads and lengths through capacity eight give 482/482 matches.
408 nonfull cases compare the entire backing including spare bytes. For 74
full cases the stub linearizes, so compare logical order, all prior row bytes,
capacity, length and the new 28 bytes only. Physical growth and head selection
rely on the parent verifier and Rust tests. No padding value is inferred for
fresh storage.

baseline.log retains the initial failure with the unmodified growth stub
(use b.Harness instead of LinearGrowth in replay.py). Capacity one doubled
to two there. The packet-local stub now applies the four-slot minimum verified
in the parent. Mutating each final store displacement from 12 to 13 changes
the evaluated ring. Flipping the saved input word fails Rust comparison.

## Remaining scope

No byte masks, new compiler window, registration or gate requested. Owner
windows already exist as obws-5911890 and obws-5911b30. Allocator identity,
shared insert effects, native spare bytes, unwind and whole ELF identity remain
open. Next trace the stored argument into the guarded head consumption.
