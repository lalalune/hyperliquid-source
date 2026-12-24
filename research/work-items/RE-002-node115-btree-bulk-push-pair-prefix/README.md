# RE-002 #11390: BTreeMap bulk_push for a 32-byte key and an 88-byte value (0x1cfdaf0)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses. Static analysis only: nothing from the node is executed. No gate is requested.

## Result

One function, 2,784 bytes: NodeRef<Owned, K, V, LeafOrInternal>::bulk_push over DedupSortedIter<K, V, vec::IntoIter<(K, V)>>
at 0x1cfdaf0..0x1cfe5d0 equals the body rebuilt from [harness/pair-list](harness/pair-list) outside its 35 relocation
fields (2,644 of 2,644 bytes; 2,649 raw-equal). Its 3 panic locations (alloc btree/node.rs) agree.
Callee and data fields are bound from #115 and checked for one-to-one consistency by the shared checker of
[unit-sweep](../RE-001-node115-unit-sweep/); link placement is not predicted.

Types are stand-ins (layout, comparison and drop code only): key [u8; 32], value S2<[u64; 2], V0>, where V0 is the
72-byte record that matched 0x1d25060 in [btree-bulk-push-layouts](../RE-001-node115-btree-bulk-push-layouts/README.md)
(shared string, vector of 360-byte items, four plain words, one plain word). Component foundation, dependency rust-alloc:
the only caller is BTreeMap::from_iter 0x23b39d0 (registered by deploy-action-content, also stand-in types).

## Observed

- Input vector elements are 0x78 bytes: key at 0, two plain words at 0x20, the vector capacity niche at 0x30.
- The duplicate-key drop calls 0x1c5de20 at value offset +0x10, the same callee 0x1d25060 uses for its whole value:
  the pair drop reduces to the inner record drop.
- bulk_steal_left (0x1cc1140) and the item drop (0x26b4bd0) are out of line.

## Build parameters (fitted)

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 8 codegen units through the unit-sweep wrapper. The harness also
defines collect0 / remove0, the map of 0x1d25060 itself; without them the body has the right length but other register
allocation. remove keeps bulk_steal_left out of line. These are build devices, not claims about the node source.
The crate keeps the name shared-list: renaming it changed the unit split in a trial.

[controls.py](controls.py) rebuilds edited copies (without x_big, without collect0/remove0, without remove,
value S2<u128, V0>); [offline.log](offline.log) has the check run and the controls output, which is the evidence for
each variant.
Observed in that output: without collect0/remove0, without remove, and with the u128 value the body no longer
matches (2,784 B with other registers, 3,744 B, 2,896 B). Without x_big it still matches, so x_big is not needed for
this body; it is kept only so the committed harness stays the one that was checked.

## Unknowns

- The real key and value types, and so the first-party owner of the map.

## Reproduce

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-btree-bulk-push-pair-prefix/harness/pair-list/Cargo.toml
    python3 -B research/work-items/RE-002-node115-btree-bulk-push-pair-prefix/check.py --out work/pair-prefix
    python3 -B research/work-items/RE-002-node115-btree-bulk-push-pair-prefix/controls.py --out work/pair-prefix-controls
    python3 -B -m unittest tests.test_residual_unit_sweep_115
