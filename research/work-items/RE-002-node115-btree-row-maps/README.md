# RE-002 · B-tree bulk builds of row maps: 0x1cde9f0, 0x359a7a0, 0x3537be0, 0x3542200, 0x356af10 and their callers

- Component foundation, dependency group rust-alloc. Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: the byte comparison is an observation. The key and value types are layout stand-ins.
- Static analysis only. The captured binary is never executed, and the harness programs are compiled but not run.

## Result

Every body below is a complete FDE and is equal to the compiler output outside the compiler's own relocation fields. Every
relocation field is resolved in the target.

<!-- table -->

20 functions, 20398 bytes.

| Function | Bytes | Raw equal | Fields | Seed | Source symbol |
|---|---:|---:|---:|---:|---|
| `0x1cde9f0..0x1cdf6dc` | 3308 | 3158 | 39 | 201 | `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::c` |
| `0x2355c40..0x235601b` | 987 | 921 | 17 | 201 | `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T, I>>::from_iter` |
| `0x23b8800..0x23b89a7` | 423 | 378 | 12 | 178 | `<alloc::collections::btree::map::BTreeMap<K, V> as core::iter::traits::collect::FromIterat` |
| `0x34a5eb0..0x34a5f7e` | 206 | 184 | 6 | 178 | `core::ptr::drop_in_place<core::option::Option<core::option::Option<(bulkpush_lib::Pair<u64` |
| `0x34a6ba0..0x34a6c6e` | 206 | 184 | 6 | 178 | `core::ptr::drop_in_place<core::option::Option<core::option::Option<(u64, alloc::vec::Vec<b` |
| `0x34a9970..0x34a9a5e` | 238 | 205 | 9 | 178 | `core::ptr::drop_in_place<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<bul` |
| `0x34aa870..0x34aa95e` | 238 | 205 | 9 | 178 | `core::ptr::drop_in_place<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<u64` |
| `0x3537be0..0x35385f3` | 2579 | 2436 | 37 | 178 | `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::c` |
| `0x3542200..0x3542b53` | 2387 | 2231 | 40 | 178 | `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::c` |
| `0x356af10..0x356b793` | 2179 | 2027 | 39 | 178 | `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::c` |
| `0x359a7a0..0x359b2b0` | 2832 | 2696 | 35 | 148 | `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::c` |
| `0x364f930..0x364fbb6` | 646 | 642 | 1 | 178 | `<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<K, V, I> as core::iter::tra` |
| `0x3654830..0x3654a67` | 567 | 563 | 1 | 178 | `<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<K, V, I> as core::iter::tra` |
| `0x4591560..0x4591887` | 807 | 799 | 2 | 178 | `<alloc::collections::vec_deque::VecDeque<T, A> as core::ops::drop::Drop>::drop` |
| `0x5154930..0x5154af4` | 452 | 408 | 12 | 178 | `<alloc::collections::btree::map::BTreeMap<K, V> as core::iter::traits::collect::FromIterat` |
| `0x5156e80..0x5157031` | 433 | 389 | 12 | 178 | `<alloc::collections::btree::map::BTreeMap<K, V> as core::iter::traits::collect::FromIterat` |
| `0x516fbd0..0x516fd77` | 423 | 379 | 12 | 178 | `<alloc::collections::btree::map::BTreeMap<K, V> as core::iter::traits::collect::FromIterat` |
| `0x585a1c0..0x585a4e7` | 807 | 801 | 2 | 178 | `<alloc::collections::vec_deque::VecDeque<T, A> as core::ops::drop::Drop>::drop` |
| `0x5b271c0..0x5b272cc` | 268 | 242 | 8 | 178 | `core::ptr::drop_in_place<(bulkpush_lib::Bytes<20_usize>, bulkpush_lib::Choice)>` |
| `0x5b28ff0..0x5b2918c` | 412 | 379 | 10 | 100 | `core::ptr::drop_in_place<[(bulkpush_lib::Bytes<20_usize>, bulkpush_lib::Choice)]>` |

<!-- table -->

## Implementation and comparison

- The code is the standard library of rustc 1.95.0: `BTreeMap::from_iter`, its `DedupSortedIter` and `bulk_push`, and the drops of
  the rows they consume. The node uses it with private row types. [rows.rs](harness/src/rows.rs) declares types with the same layouts.
- *Observation*: each `bulk_push` allocates one leaf size and one internal-node size, moves keys and values with fixed strides, and on
  unwind calls the drop of one row type. *Inference*: key size, value size and the order and kind of the owned fields of each row
  follow from these. [l1_map.rs](harness/src/l1_map.rs) is a copy of `src/node115-base/src/l1_map.rs`, whose small and large
  forms explain the two-way drops.
- *Unknown*: the names of the private types, the meaning of plain data fields, and the type parameters that leave no trace in code,
  for example whether an 8-byte field is a number or a unit-only enum.
- How rustc splits a crate into codegen units decides which of these helpers are inlined. [gen.py](harness/gen.py) therefore takes a
  seed and chooses which maps the crate holds, the number of codegen units and unrelated filler modules. No part of it is
  derived from target instructions. The seeds in [packet.json](packet.json) come from a search over seeds 1 to 400.
- [build.sh](build.sh): rustc 1.95.0, edition 2024, opt-level 3, overflow checks, ThinLTO, jemalloc 0.6.0. Two builds in separate
  directories give identical bodies.
- [census.py](census.py) resolves each field from the target. Calls must land on one function start (or the import of the same
  name) per symbol, seed and address region, GOT fields on a relocated slot, and constants, vtables and panic Locations must be equal.
- Controls: the check fails for a target shifted by one byte either way and for a single flipped bit outside the fields. Seeds that
  give another split give other sizes for the same source symbol and are not counted.
- 0x23b8800 and 0x516fbd0 are one source function in two copies, and so are 0x4591560 and 0x585a1c0. Each copy calls its own
  callees, so symbols are bound per region.

## Limits

- Equal bytes do not name the node's types. Another type with the same layout gives the same code.
- Callee names come from the source symbols. Callees with no own window get no credit here.
- The same builds reproduce 0x458ea60, 0x3d604e0 and 0x3d63900, which main already has, and 0x234d740, 0x2356d00 and 0x23b5a10, which another worker has
  claimed. They are left out.
- Unwind tables, final placement and the private callers are outside this packet. No gate change.

## Reproduce

```sh
p=research/work-items/RE-002-node115-btree-row-maps
cp $p/harness/src/rows.rs $p/harness/src/lib.rs
cargo +1.95.0 fetch --locked --manifest-path $p/harness/Cargo.toml; rm $p/harness/src/lib.rs
make fde-index
bash $p/build.sh work/btree-row-maps               # all seeds, twice
python3 -B $p/census.py --write work/btree-row-maps   # objects to census.json and bodies.bin, then recheck
python3 -B $p/census.py                               # recheck only
```

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x34a5eb0, 0x34a6ba0, 0x34a9970, 0x34aa870, 0x5b271c0, 0x5b28ff0 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
