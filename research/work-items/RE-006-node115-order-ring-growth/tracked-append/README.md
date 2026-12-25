# RE-006 #3915 — join the level tracker and the ring append

Orderbook on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c96c6198470dd60d936626fa68f396ba08c736e2. Independent Rust in
src/node115-order-ring-growth/append.rs with the existing Cargo.lock.

## Reproduce

From repository root run
`bash research/work-items/RE-006-node115-order-ring-growth/tracked-append/run.sh`
with Python assertions enabled. offline.log contains tool versions, input
hashes, owner FDE hashes, selected disassembly, fixtures digest and results.
Only local reconstruction and offline analysis run. The initial archive
comparison with distinct basenames differed at six member-name digits.
Using identical basenames in separate directories gives identical archives.

## Evidence

The two 663-byte FDEs start at ELF VAs 0x5911890 and 0x5911b30.
At owner+0x1af, calls to 0x58df360 and 0x58df790 produce the payload.
Both paths save RAX in RBX and pass it in RCX to 0x4dbe910 at +0x1d7
along with the level map and saved key. Neither branches on the returned
old value. The level argument patches the copy at stack +0x6c and +0x74.
Only equality of capacity and length causes the grow call. The stores at
+0x232 through +0x243 write the same key and patched copy. Both restore
RAX from RBX at +0x244. See level-insert for tracker semantics and
append-transition for growth and padding evidence.

## Implementation and comparison

Previously callers had to sequence separate operations. track_and_append
takes the shared result and surviving copy bytes, updates the level map,
appends even on replacement and returns the shared result. Invalid ring
descriptors are local errors checked before mutation. Allocation failure
after insertion has no rollback guarantee. No native failure claim.

The static owner evaluator stubs the callees. It overwrites the first
four copy bytes at the shared call and changes both tracker return words.
The Rust driver checks the map against the observed call arguments,
alternating a 64-row replacement and promotion on a miss. Ring capacity
0 through 8 covers every valid head and length for both owners. Growth
is linearized with minimum four as in append-transition. Full cases check
the old logical rows and 28 new live bytes. Other cases check all backing
bytes. The map fixtures are synthetic and independent of the ring history.
No native callee execution or compiled owner comparison, masks or byte credit.

## Results and limitations

16 tests pass including repeated replacement across growth and expiration.
482 traces match including 74 full cases. Changing the final register move
in each owner loses the result. Corrupting the recorded key, payload or
return independently fails comparison. Six sibling run.sh replays passed
(level-insert, append-transition, tree-remove, tree-drain, flat-search,
flat-drain). No gate requested. Next recover the range selection feeding
the shared call from 0x4dce580 and 0x4e188f0.
