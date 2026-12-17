# RE-007 #3916 risk — live lookup and deferred heap restoration

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8051edeea14ec4d1fd751e34e6c28dcacf63366f. Change types: non-ui.

## Reproduce

From root with fresh work paths. Versions and input hashes in results.txt.
Only local Rust fixtures run. The Python machine interprets static ELF bytes.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/dispatch-drain
bash "$q/replay.sh" work/drainA | diff - "$q/results.txt"
bash "$q/replay.sh" work/drainB | diff - "$q/results.txt"
bash "$q/../dispatch-prefix/replay.sh" work/drainC >work/prefixnew
diff <(sed '3d' "$q/../dispatch-prefix/results.txt") <(sed '3d' work/prefixnew)
cargo test --locked --offline --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Proof of change: dispatch-prefix stopped at +0x1e2. Independent Rust
src/node115-oracle-nested-keys/src/dispatch.rs now joins Walk to the
second pass through normal return. ELF VAs 0x5a164d0 + i*0x640 for i=0..3,
1594 bytes each. Full FDE bytes and hashes in results.txt. See dispatch-prefix
for all edge operands and RE-006-node115-twap-advance-source/heap-bodies
for the separately established priority comparison and layout.

At +0x24c the pop at 0x4ecae60 takes the original owner. A zero dword
at output+8 ends the loop. Otherwise the address at +20 and unsigned
key at +0 index owner+24. Tree paths use address keys at node+360,
32-byte child headers and inner values at node+96 with stride 104.
Ring paths call 0x57f4ac0 and 0x57f36b0, wrap by capacity and index
56/112-byte entries. Both compare the first inner value word against
saved RSI. Equality reaches +0x50b with fresh 2^63+1 and the same
forwarded arguments as +0x1bb. Missing addresses, keys and unequal
words defer the complete 40 bytes. +0x5aa pushes each back via 0x4ecb990
in pop order. No timestamp cutoff observed.

Test results: 112 cases per caller, queue lengths 0,1,2,4,9,17,33,
all four tree/wrapped ring pairs, zero and maximum selection, stable
and callback-cleared live maps. All 896 first and 592 second visits
matched including queue lengths, as did 3632 restored rows in heap
array order. Every first visit clears the filtered map. Mutating the
tree equality branch or changing tag increment to decrement diverges
in all four bodies. Two builds gave identical probe hashes and traces.
Three Cargo tests passed. Earlier prefix replay differed only at the
lib.rs input hash (module export), retained historically.

Runtime logs: results.txt includes representative lines, SHA-256 over
each caller's complete lines with LF and mutation outputs. No byte
identity claimed or masks applied. Hooks model memcmp, allocation,
copy, temporary vector growth and visits. Heap push/pop and both ring
searches use target instructions. Only single-node trees here. Unwind,
visitor internals, tag meaning beyond the initial word and broader risk
semantics remain open. No gate or registration. Next compare compiled
caller code and its helper bindings.
