# RE-002: Which build gives node 115 the quicksort and drift::sort of the set-membership sort?

- Component: `foundation`, dependency `rust-core` (issue 11390)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: 2 complete functions are equal outside relocation fields, and all 52 relocation fields resolve
  equal; not linked.
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

| Function | Start VA | Bytes | Probe layout |
| --- | --- | ---: | --- |
| `core::slice::sort::stable::drift::sort` | 0x3e1cc70 | 5278 | `third` |
| `core::slice::sort::stable::quicksort::quicksort` | 0x42fedf0 | 6266 | `second` |

Total 11544 bytes. They complete the cluster of
[RE-002-node115-rust-core-vset-sort](../RE-002-node115-rust-core-vset-sort/README.md), which found the comparator
`(!set.contains(addr), Reverse(u64), addr)` over 32-byte rows and four of the helpers, and left these two open.
The Rust source of the sort is unchanged from that packet. Only the codegen units differ.

## Observations

- In #115, `merge` is inlined into `drift::sort` (15 `memcmp` calls: 9 from the run finder, 6 from the merge) while
  the quicksort stays a call through the GOT. So `merge` and `drift::sort` share a codegen unit without the
  quicksort. With 16 units (one unit per library module) `drift::sort` has 3548 bytes and calls `merge`.
- The #115 quicksort repeats part of the set search on the path where the tree has no root (20 `memcmp` calls
  against 18 with 16 units, 5731 bytes). rustc gives this form when the B-tree search shares a unit with the quicksort.
- The probe reaches both splits with unrelated users of the same library modules (one stable sort, two or three
  unstable sorts, four small sets) and 6 units. They are a build device, not a claim about the node.
- `packet.py --check` (offline.log): every byte outside relocation fields is equal; 52 fields resolve equal; 666
  one-bit changes and 2 one-byte shifts of the compiled bodies are rejected. No field was filled from the target.

## Inference and limits

- Layout `third` gives both bodies, but there its `median3_rec` has 2327 bytes, not the 2059 of 0x435c210. Layout
  `second` gives the quicksort with the right pivot helper and small sort. No single build here gives the whole cluster.
- `Row` and its field names are stand-ins with the target layout. The caller of the driftsort entry 0x36ea3e0 is not
  identified (only a GOT slot, 0x64e9100, points to it).
- The code is upstream `core` code and is tagged `rust-core`. No gate changes.

## Reproduce

Needs tikv-jemallocator 0.6.1 in the local cargo registry (`--offline --locked`). The matcher is the one of the
first packet.

```sh
P=research/work-items/RE-002-node115-rust-core-vset-sort-pair
T=research/work-items/RE-002-node115-rust-core-vset-sort/tools/packet.py
$P/build.sh OUT && python3 -B $T $P --rebuild --objects OUT/objects
python3 -B $T $P --check
```
