# RE-001 #3929: BTreeMap bulk construction for nine record layouts, thirteen functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF
virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.

## Result

`NodeRef<Owned, K, V, LeafOrInternal>::bulk_push` over `DedupSortedIter<K, V, vec::IntoIter<(K, V)>>`, the loop
behind `BTreeMap::from_iter`. Every body equals the node function outside its relocation fields.

| FDE | Bytes | Key | Value that gives this body | Harness |
| --- | --- | --- | --- | --- |
| 0x354b520 | 2,434 | u64 | 72: optional word, small map of 20-byte keys to 16 bytes, set of 20-byte keys | address-stake |
| 0x4d069d0, 0x4d10f10 | 1,801 each | u64 | 216: two variants, see below | two-body-row |
| 0x3590a10 | 2,961 | 32 bytes | 128: two strings, small map of 20-byte keys to 16 bytes, 48 plain bytes | named-map |
| 0x1d25060 | 2,603 | 32 bytes | 72: shared string, vector of 360-byte items, plain words | shared-list |
| 0x358f8e0 | 1,820 | enum, 23 byte values | set of 20-byte keys | kind-set |
| 0x1cf8fa0, 0x4d0e240 | 2,403 each | enum, 23 byte values | set of 20-byte keys, `bulk_steal_left` inlined | kind-set-build |
| 0x3586480 | 1,754 | enum, 5 byte values | set of 20-byte keys | five-set |
| 0x35830c0 | 1,775 | word and bool | set of 32-byte keys | flag-set |
| 0x4ca84c0 | 2,332 | u64 | 56: small map of 20-byte keys to 8 bytes, set of 20-byte keys | stakes |
| 0x1cf19e0, 0x4cc3e30 | 1,695 each | 32 bytes | 376: vector of 32-byte items, two-way choice over small maps, 176 plain bytes | map-choice |

The named-map harness also yields 0x3dd19b0 (934 bytes), `Vec::from_iter` over the ring iterator that feeds the
same map. In total 14 functions, 28,411 bytes.

"Small map" is an enum of a ring of pairs and a B-tree map, tagged in the ring capacity, as in the earlier packets.

## What the bodies decide

- Equal adjacent keys are dropped inside the loop, so the value's drop glue and its field order are visible, and the
  comparison shows the key: 0x358f8e0 compares a byte tag and treats values 0 to 7 as the inner byte of the
  last variant.
- The 216-byte row has a tag at 0. The second variant keeps its body eight bytes higher behind a niche value of the
  first variant's own tag, as in `RE-001-node115-address-record-bulk-push`.
- Plain fields are only a size. Their split into words, the item types behind a vector and all names are stand-ins.

## Fitted build parameters

rustc merges codegen units by size, and the merge decides what is inlined into `bulk_push`. Unit count (5, 8 or 10) and
the unrelated functions in [fill](fill) were chosen by search so that the split agrees with the node's. They
contain no target data and say nothing about the node's own crates. What varies with them is
the inlining of `DedupSortedIter::next`, `IntoIter::dying_next` and `bulk_steal_left`.

## Reproduce

```
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-btree-bulk-push-layouts/harness/stakes/Cargo.toml
python3 -B research/work-items/RE-001-node115-btree-bulk-push-layouts/check.py --out work/bulk-push-layouts
python3 -B -m unittest tests.test_residual_unit_sweep_115
```

rustc 1.95.0, opt-level 3, overflow checks, thin LTO. The checker, its controls and its limits are those of
[RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/); [offline.log](offline.log) is a second build in a new
directory. The panic locations (alloc `btree/node.rs`) agree. Callee fields are bound from #115 and checked for
one-to-one consistency; link placement is not predicted.
