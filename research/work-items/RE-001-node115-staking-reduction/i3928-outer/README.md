# RE-008 #3928 staking member traversal after an epoch hit

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9d950e353d78f31ade4eb12490498292091ffff0 projected one descriptor only.
Independent MIT Rust in src/node115-staking-projection/src/lib.rs now
streams the entire member sequence to a fallible sink. No dependency change.

## Reproduce

From repository root, using the platform and compiler in offline.log.
Only the compiled Rust probe and tests run natively. replay.py builds
the library and probe with rustc -O, edition 2021. Use this revision
for exact source hashes. The sibling replay's historical hash changes.

```sh
r=research/work-items/RE-001-node115-staking-reduction
python3 "$r/i3928-outer/replay.py" | diff -u "$r/i3928-outer/offline.log" -
python3 "$r/i3928-tree/replay.py"
cargo test --offline --locked --manifest-path src/node115-staking-projection/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Test results: 11 tests passed, 2043 prior descriptor cases passed.
Proof of change: 582 complete sequences with 2513 records matched at the append boundary.
Runtime logs: [static comparison and instruction bytes](offline.log).

ELF VAs within 0x36c7b30..0x36c7f6d. Start at 0x36c7c2a with RAX
pointing to the selected 48-byte value. Ordinary mode consumes two spans
of 104-byte slots, stepping to +32 for the nested descriptor. Sentinel
2^63 selects the iterator call at 0x36c7d85. Its FDE 0x37c5530..0x37c5759
yields key RAX at node +32*i and value RDX at +0x168+72*i. Parent at
+0x160, edge and count at +0x480/+0x482 and children at +0x488 explain
the second layout in walk_tree. Internal values precede the right child.
A null key ends traversal. The caller uses only the value for projection.

## Implementation and comparison

The interpreter follows both outer paths, the reducer and inner iterator
(see i3928-tree for those bytes), intercepting only 0x3901070 to record
RSI's 48 bytes and supply AL=0. Stop at 0x36c7efa. Compare every byte in
order without masks, including empty sequences. Inputs mix wrapped weights
and tree weights, outer capacities 0..8, both head encodings, null root,
leaf and internal widths up to 11 and height up to two with partial counts.
Some counts coincide. Changing right to left descent or shifting the first
metadata tail produces the logged divergences. Rust tests check short storage,
exhaustion and early sink termination as local guards.

## Results and limitations

Assume consistent native links. No arbitrary graph validation, panic or
allocation emulation. No compiled identity, relocation or two-build claim.
0x37c5530 already has a sysroot comparison. No registration or gate requested.
Next trace the exact epoch lookup into the selected 48-byte value.
