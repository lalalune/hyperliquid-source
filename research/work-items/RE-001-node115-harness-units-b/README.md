# RE-001 #3929 · More committed harnesses at other codegen-unit counts

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependencies vendored-crates, rust-core
and rust-alloc. Static comparison only.

This continues [RE-001-node115-harness-units](../RE-001-node115-harness-units/), which
explains the method: harnesses of earlier packets, unchanged, with another
codegen-unit count for their own package. [plan.tsv](plan.tsv) lists the thirteen settings.

## Observations

<!-- table -->
26 whole FDEs, 20,006 bytes. All 18,236 bytes outside 441 four-byte
relocation fields are equal and 18,267 are raw equal. 26 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x155a430 | 1,915 | `hashbrown::raw::RawTable<T,A>::reserve_rehash` | alert2 | equal |
| 0x21d8d70 | 48 | `core::ptr::drop_in_place<deps_requests::payloads::MultiSigAction>` | content16 | equal |
| 0x260fbd0 | 235 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_map` | bloom4 | equal |
| 0x2611ac0 | 811 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_tuple_variant` | pair4 | equal |
| 0x2612010 | 806 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_struct_variant` | pair2 | equal |
| 0x26728d0 | 571 | `<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<K,V,I> as core::iter::traits::iterator::Iterator>::next, 408-byte entries` | driftsort4 | equal |
| 0x36dc0e0 | 343 | `core::ptr::drop_in_place<core::cell::UnsafeCell<rayon_core::job::JobResult<(CollectResult, CollectResult)>>>` | collect4 | equal |
| 0x3d17070 | 1,364 | `tokio::runtime::task::raw::poll` | transport2 | equal |
| 0x3da2be0 | 1,658 | `<alloc::vec::Vec<T,A> as core::clone::Clone>::clone, 152-byte rows` | clone16 | equal |
| 0x3ddbda0 | 151 | `<<rayon::iter::zip::Zip<A,B> as rayon::iter::IndexedParallelIterator>::with_producer::CallbackB<CB,A> as rayon::iter::plumbing::ProducerCallback<ITEM>>::callback` | root4 | equal |
| 0x45a5850 | 508 | `<serde::private::ser::content::SerializeStruct<E> as serde_core::ser::SerializeStruct>::serialize_field` | pair4 | equal |
| 0x466fe10 | 1,012 | `serde_core::ser::impls::<impl serde_core::ser::Serialize for core::option::Option<T>>::serialize` | pair2 | equal |
| 0x47200c0 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x4721110 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x4722230 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x4722840 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x47272b0 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x4727630 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x4729180 | 975 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x47299f0 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x472a2b0 | 882 | `<serde::private::ser::TaggedSerializer<S> as serde_core::ser::Serializer>::serialize_newtype_variant` | pair2 | equal |
| 0x472f200 | 511 | `<serde_json::ser::Compound<W,F> as serde_core::ser::SerializeTupleVariant>::serialize_field` | pair2 | equal |
| 0x4d5aae0 | 571 | `<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<K,V,I> as core::iter::traits::iterator::Iterator>::next, 408-byte entries` | driftsort4 | equal |
| 0x4ef4150 | 413 | `indexmap::map::IndexMap<K,V,S>::get_index_of` | approve2 | equal |
| 0x51d3e30 | 705 | `alloc::collections::btree::map::BTreeMap<K,V,A>::insert` | btree2 | equal |
| 0x562d7d0 | 353 | `core::ptr::drop_in_place<core::cell::UnsafeCell<rayon_core::job::JobResult<rayon::iter::collect::consumer::CollectResult<m::r2::Elem136>>>>` | glue2 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. Data constants, panic locations (path suffix, line and column), method
tables and jump tables agree, and a symbol has one address within a function. For the
`TaggedSerializer` functions that includes the variant name, so 0x47200c0, 0x4721110,
0x4722230 and the other copies of one body are told apart by their name. A called
function is marked "equal compiled body" when the same build's body of that symbol
equals the FDE at the called address outside its fields. The 73 operands marked "other function"
are listed with symbol, address and size only. 0x3d17070, a tokio task poll, reads the
panic counter of its thread directly; the four fields give one block, at -0x460
from the thread pointer.

## Inferences and limits

The settings are probe choices that reproduce the bytes. They do not give the unit
counts of the node's crates. Types in the labels are those of the harness, and a
function with the same body for another type would fit as well. Operand addresses are
read from #115. No link was attempted. No gate change.

Not matched: 0x47233f0 (882 bytes) has the same code as its neighbours, but its
variant name is `JJ`, which the harness does not write.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-harness-units-b
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/harness-units-b.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-5): window 0x51d3e30 (alloc::collections::btree::map::BTreeMap::insert) is now tagged dependency rust-alloc instead of rust-core, in targets.json, census.json and the registry shard: the item is defined in alloc. No extent, body, relocation, label or count changed.
