# RE-005 #3917 bridge withdrawal vacant ring insertion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at working revision ce967b3888a39d106d66684a1232fe11b93157b3.

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-ring-insert/run.sh`.
Only synthetic probes and crate tests execute. See offline.log for Rust,
Python, Capstone, lock and source hashes, options and ELF VA bytes. Checkout
prefix removed. Replay extends the sibling withdrawal-ring-slot fixtures.

## Evidence

Change types: non-ui
Test results: 15 tests per debug/release profile and 11287 static-model cases per opt level.
Proof of change: src/node115-bridge-request-abi/src/slots.rs update_ring now consumes the prior vacant result below 64. tests/slots.rs checks conversion and replacement.
Runtime logs: [offline.log](offline.log)

Within FDE 0x3cddd50..0x3cde2f9 the 0x45521d0 return discriminant
and unsigned length >=64 combine at 0x3cddf00. On an ordinary miss
0x3cddfb3..0x3cde00e packs key (two 16-byte copies) then payload
(four 16-byte copies and one qword) and passes the search index in RSI.
FDE 0x454a6b0..0x454a7d1 rejects index > length and grows on equality
of length and capacity via GOT 0x64e5e58. It shifts the suffix when
length minus index is smaller than index. Ties shift the prefix and
decrement head modulo capacity. Both arms call 0x456f930. The destination
stride is 104, length increments and the full initialized row is stored.
The caller keeps index in RBX and jumps to 0x3cde27a.

## Implementation and limits

Independent Rust VecDeque insertion with nine LE words, no new dependencies.
The static branch model checks the split without growth and every logical
row even on growth. Both builds agree on 30067425 bytes each across 5318
hits, 5185 inserts and 784 conversion exits. Three altered helper bytes
individually fail fingerprint equality. Invalid tag rejection and the
NeedsConversion result are local boundaries. No conversion mutation,
allocator identity, panic behavior, caller byte equivalence or signing claim.
No masks, new registration or gate requested. Next compare a standalone
alloc insert instantiation and close its call and data references.
