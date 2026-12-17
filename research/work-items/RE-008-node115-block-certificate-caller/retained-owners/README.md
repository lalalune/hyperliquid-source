# RE-008 #3926 retained owner handoff

Consensus Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b534700aba4368d0d6e10747dd4f95cc3666e9f7. MIT Rust.

## Evidence

RE-012 gossip-client-batch retained two references per owner. The
previous retained-proof replay ended at the inner result. Now
src/node115-certificate-caller/src/owners.rs models the separate
destination and last-reference transitions. ELF VA FDE
[0x5b2b500,0x5b2b5df) calls 0x4fadcc0 at 0x5b2b529.
All 45 normal instructions through ret at 0x5b2b5a4 are covered by
five static paths. Tag 46 writes the owner pair at +8 and +16 and
the tag only. Otherwise the entire 72-byte scratch record is copied
before either locked decrement. Unspecified scratch bytes remain
unspecified. The initial path check assumed success enumerated first.
The walker visits the taken rejection edge first, so the expected
list was rotated while retaining every ordered action.

Slots 0x64e4f98 and 0x64e4fa0 resolve to 0x5a8d7c0 and 0x5a8b3e0.
The first cleans up the hash vector, parent and proof. The second
walks 40-byte entries with owner pointers at +32 and a nested slow
call through 0x64e4cb8. Both guard the +8 decrement against address
-1. Zero selects tail transfers via 0x64df4a0 with sizes 872 and 40,
independently supporting the owner extents. Strong and weak are
inferred roles. Snapshot arithmetic assumes isolated valid owners.

## Reproduce and limits

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/retained-owners/check.sh`.
[Offline log](offline.log) records versions, disassembly, relocation
rows, action traces and locked debug and release results. Both profiles
passed 21 tests. tests/owners.rs checks 256 tags with distinct buffers
and 16 strong/weak combinations using a missing-proof row. Contents
events abstract field destruction. No native concurrency, unwinding,
allocator execution, compiled match, masks or full gate claimed.
Next resolve the nested attachment slow release at 0x5a8e7c0.
