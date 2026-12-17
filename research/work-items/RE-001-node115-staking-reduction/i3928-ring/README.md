# RE-008 #3928 staking ring to append handoff

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 54c4f519809f9e7a1abfc5ca6f993586f4aeef36 accepted pre-yielded rows only.
Independent MIT Rust in src/node115-staking-projection/src/lib.rs now takes physical
slots, head, length and metadata via project_ring. Same dependency-free Cargo.lock.

## Reproduce

From repository root, offline. The probe runs newly compiled Rust only.
Tool versions, source digest, original instruction bytes and comparisons are in offline.log.
The replay uses the repository's static Python interpreter and rustc -O (edition 2021).

```sh
p=research/work-items/RE-001-node115-staking-reduction/i3928-ring
python3 "$p/replay.py" | diff -u "$p/offline.log" -
python3 "$p/../verify.py" --target artifacts/node/115/hl-node
cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml
```

## Evidence

Change types: non-ui
Test results: 5 unit and 2 integration tests passed, parent verifier passed.
Proof of change: 0/1251 mismatched complete 48-byte handoffs including wrapped partial occupancy.
Runtime logs: [offline static replay](offline.log). No captured execution.

ELF VAs, half-open. Within FDE 0x36c7b30..0x36c7f6d interpret register setup
0x36c7cfe..0x36c7d22 then assume a successful outer yield with RDX pointing
at the nested descriptor. Interpret 0x36c7d93 through the argument setup before
0x36c7ee4 including the real direct edge 0x36c7ea9 to FDE 0x4351de0..0x4351f56.
RDX+32 and +52 supply metadata. On the non-sentinel branch the four words
act as capacity, data, head and length. Zero length skips the head. Otherwise
0x36c7e15 selects capacity for subtraction on unsigned head >= capacity.
The resulting tail and wrapped prefix advance by 32. Tag 2 sums +24 with
carry saturation and hands off total then both metadata fields via RSI.

## Implementation and comparison

Capacities 0..8, all valid lengths, nonempty heads below twice capacity,
empty head usize::MAX, bit-distinct, overflow and zero patterns. Rust rejects
oversize lengths and heads still out of range after one subtraction as API
guards. No malformed target behavior inferred. Three in-memory mutations
detected (offset, carry, second-span scale). Changing cmovae to cmova at
0x36c7e15 was indistinguishable across the suite. At head equal to capacity
this permits an empty first span followed by the same rows.

## Results and limitations

No byte masks, compiled identity comparison, window registration or gate
requested. Outer iteration, append effects, pointer validity and tree traversal
are outside this check. Next trace the sentinel case through 0x37c4430.
