# RE-005 #3917 bridge withdrawal contract lookup

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base b705b360af70c1e116a0907ab191eb7b3d03f752.

## Reproduce

From the root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-contract-lookup/run.sh`.
Versions, source and lock hashes, ELF VA bytes and FDE extents are in
[offline.log](offline.log). Checkout prefix and trailing spaces removed.
Static analysis and independent Rust only.

## Evidence

Change types: non-ui
Test results: 19 tests per Cargo profile. Both rustc levels matched 25,284 probe bytes across 652 hits and 552 misses each.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs previously required an already resolved address. withdrawal_contract now resolves the network and packed name in a detached registry.
Runtime logs: [offline.log](offline.log)

At 0x4526e60 the mode supplies the formatter argument. Relocations
resolve Chain display (already registered by constants), formatting,
short string conversion and lookup. Replay follows all four signed
table entries at 0x4820f4 and the literal prefix at 0x44e9b6.
The resulting 12 or 14 bytes take the short branch at 0x1546ac2.
See RE-001-node115-shortstring-le-u128-fold for the recurrence and
bridge-request-abi-all-tags-115 for prior wrapper attribution.

New connection to 0x154ad50. CL is 3 XOR (mode == 3), independent
of the name. Outer count +0x112, keys +0x114, descriptors +8 stride
24, edges +0x120. On equality the descriptor yields inner root and
height. Inner count +0x196, unsigned key pairs +0 stride 16 compared
by two subtract-with-borrow chains against RSI and RDX, edges +0x1a0.
The pointer starting at +0xa4 advances by 20 before equality, hence
value zero at +0xb8. Success copies 16+4 bytes at output +1 and sets
tag one. Null roots and exhausted descents reach 0x154af6b or
0x154aece and write only zero to the tag. The wrapper branches to
0x45270af, whose location and Option unwrap message are checked.

## Comparison and limits

The Python model derives keys from target bytes, scans sorted rows
by limb comparison and contrasts Rust BTreeMap lookup. Probe padding
is synthetic. Flip every network and key bit separately, mutate all
address bits and include competing entries across 256 networks.
Public fixtures come from the two literal rows in
bridge-contracts-and-state-layout-115. Local and Sandbox are synthetic.
Valid initialized maps only. Locking, loading, allocator and native
tree layout are outside this logical model. Invalid mode rejection is
a Rust guard. No masks, compiled body registration or gate requested.
Next connect the caller unwrap after the request hash, before recovery.
