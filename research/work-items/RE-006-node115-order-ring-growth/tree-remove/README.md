# RE-006 #3915 — deletion from a tree level and sibling redistribution

Orderbook on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 39ea0dd324c609630296273c12439e8870dea73a. New Rust in
src/node115-order-ring-growth/tree.rs exported from lib.rs, existing Cargo.lock.

## Reproduce

From root run `bash research/work-items/RE-006-node115-order-ring-growth/tree-remove/run.sh`
with Python assertions enabled. See offline.log for versions, hashes,
commands' results and both raw pairs. Checkout prefix removed. Static
analysis and local Rust tests only. Two optimized objects compare equal.

## Evidence

Previously only flat search and removal were modeled. ELF VA 0x4de02f3
passes the tree at descriptor +8 and the query to [0x51d7c30,0x51d7d79).
The null root and exhausted leaf return tag zero. Node length at +0x112
limits 16-byte keys. At 0x51d7c8e a larger resident unsigned dword or,
for equal dwords, a larger query qword advances the scan. Otherwise
equality selects removal and a lesser query descends edge +0x118+8*i.
The new Ord expresses this relation. On a hit 0x4d366c0 supplies the
payload at result +16 and a flag. Length drops once. Flag one promotes
child zero, decreases height and clears the parent at +0xb0.
The layout and calls support alloc BTreeMap removal. See compare.py
for complete FDE checks and the two paths through 0x4d20bc0 to both
balancing helpers. Only selected caller instructions are logged.

## Implementation and comparison

Controller candidates under rust-alloc, output in work/order-tree-remove.
Both complete FDEs have only relocation differences.

| File | VA range, exclusive end | Raw equal | After relocation |
|---|---|---|---|
| bulk_steal_left | 0x4c93920..0x4c93c18 | 688/760 | 760/760 |
| bulk_steal_right | 0x4c9c8d0..0x4c9cc2f | 811/863 | 863/863 |

Replay resolves only object PC32 and GOTPCREL fields with addend -4.
All 31 offsets agree with decoded RIP operands. It checks memcpy and
memmove dynamic symbols, the common inferred panic slot and relative
destination, seven messages and seven location records including the
relocated 91-byte source path, line and column. No further masks.
Flipping a bit in each resolved field separately and either entry opcode
breaks equality. Runtime symbol implementations remain open.

## Results and limitations

13 tests pass including 1024 permuted hits with repeated misses and zero
payload. The outer optimized removal inlines more work (773 vs 329 bytes)
and leaf removal also differs (2033 vs 1992). No aligned credit for either.
No claim for full tree layout, exception behavior, first-party identity
or any gate. Next connect the post-attempt size check and flat conversion.
