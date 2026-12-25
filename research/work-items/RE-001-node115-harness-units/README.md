# RE-001 #3929 · Committed harnesses at other codegen-unit counts

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, with four functions of assets and evm. Static comparison only.

Whether a generic function stays whole, and what is inlined in it, depends on how many
codegen units the crate that instantiates it has. The harnesses of earlier packets were
therefore built again with their own package at 2, 4, 8 and 16 units, and every function
of the result was compared with the FDEs that no packet covers.
[plan.tsv](plan.tsv) lists the 21 settings kept here. The sources are those of the
named packets, unchanged.

## Observations

<!-- table -->
44 whole FDEs, 23,190 bytes. All 20,922 bytes outside 567 four-byte
relocation fields are equal and 21,051 are raw equal. 42 unwind records are
equal, the others differ as the table says.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x159b470 | 305 | `serde_core::ser::Serializer::collect_str` | vecf2 | equal |
| 0x173da70 | 482 | `serde_core::ser::SerializeMap::serialize_entry` | legtx8 | equal |
| 0x173e090 | 235 | `serde_core::ser::SerializeMap::serialize_entry` | legtx8 | equal |
| 0x173eb20 | 258 | `serde_json::raw::to_raw_value` | legtx8 | equal except trailing padding |
| 0x1849e30 | 658 | `<serde_core::de::impls::<impl serde_core::de::Deserialize for alloc::collections::btree::set::BTreeSet<T>>::deserialize::SeqVisitor<T> as serde_core::de::Visitor>::visit_seq` | locus8 | equal |
| 0x1e39250 | 1,135 | `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_seq` | locus8 | equal |
| 0x22db990 | 968 | `alloy_consensus::block::header::_::<impl serde_core::ser::Serialize for alloy_consensus::block::header::Header>::serialize` | srv2 | equal |
| 0x22fd5f0 | 250 | `core::ptr::drop_in_place<jsonrpsee_types::response::Response<alloc::vec::Vec<alloy_rpc_types_eth::log::Log>>>` | srv2 | equal |
| 0x22fdfe0 | 113 | `core::ptr::drop_in_place<jsonrpsee_types::response::ResponsePayload<alloc::vec::Vec<alloy_rpc_types_eth::log::Log>>>` | srv2 | equal |
| 0x22fe3b0 | 200 | `core::ptr::drop_in_place<jsonrpsee_types::response::Response<core::option::Option<alloy_rpc_types_eth::block::Block>>>` | srv2 | equal |
| 0x22ff670 | 363 | `core::ptr::drop_in_place<jsonrpsee_types::response::ResponsePayload<core::option::Option<alloy_rpc_types_eth::block::Block>>>` | srv2 | equal |
| 0x2300870 | 302 | `core::ptr::drop_in_place<jsonrpsee_types::response::Response<core::option::Option<alloy_rpc_types_eth::transaction::Transaction>>>` | srv2 | equal |
| 0x23016a0 | 119 | `core::ptr::drop_in_place<jsonrpsee_types::response::ResponsePayload<core::option::Option<alloy_rpc_types_eth::transaction::Transaction>>>` | srv2 | equal |
| 0x23026a0 | 302 | `core::ptr::drop_in_place<jsonrpsee_types::response::Response<core::option::Option<alloy_rpc_types_eth::transaction::receipt::TransactionReceipt>>>` | srv2 | equal |
| 0x2303530 | 254 | `core::ptr::drop_in_place<jsonrpsee_types::response::Response<core::option::Option<alloc::vec::Vec<alloy_rpc_types_eth::transaction::Transaction>>>>` | srv2 | equal |
| 0x2303630 | 119 | `core::ptr::drop_in_place<jsonrpsee_types::response::ResponsePayload<core::option::Option<alloy_rpc_types_eth::transaction::receipt::TransactionReceipt>>>` | srv2 | equal |
| 0x2304060 | 121 | `core::ptr::drop_in_place<jsonrpsee_types::response::ResponsePayload<core::option::Option<alloc::vec::Vec<alloy_rpc_types_eth::transaction::Transaction>>>>` | srv2 | equal |
| 0x2304740 | 254 | `core::ptr::drop_in_place<jsonrpsee_types::response::Response<core::option::Option<alloc::vec::Vec<alloy_rpc_types_eth::transaction::Transaction>>>>` | srv2 | equal |
| 0x2304c90 | 121 | `core::ptr::drop_in_place<jsonrpsee_types::response::ResponsePayload<core::option::Option<alloc::vec::Vec<alloy_rpc_types_eth::transaction::Transaction>>>>` | srv2 | equal |
| 0x23151c0 | 262 | `core::ptr::drop_in_place<jsonrpsee_types::response::Response<alloy_primitives::bytes_::Bytes>>` | srv2 | equal |
| 0x23243d0 | 427 | `<alloc::vec::Vec<T,A> as core::ops::drop::Drop>::drop` | secr4 | equal |
| 0x23322f0 | 319 | `<rethp::BlockBody as serde_core::ser::Serialize>::serialize` | reth2 | equal |
| 0x235e980 | 984 | `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<T,I>>::from_iter` | spot4 | equal |
| 0x2380b20 | 1,066 | `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<T,I>>::from_iter` | spot4 | equal except trailing padding |
| 0x25fe820 | 326 | `<core::option::Option<T> as core::fmt::Debug>::fmt` | clone2 | equal |
| 0x2630f00 | 207 | `alloy_eips::eip7594::sidecar::_::<impl serde_core::ser::Serialize for alloy_eips::eip7594::sidecar::BlobTransactionSidecarVariant>::serialize` | srv8 | equal |
| 0x2692590 | 140 | `serde_path_to_error::de::<impl serde_core::de::Visitor for serde_path_to_error::wrap::Wrap<X>>::visit_borrowed_str` | pte8 | equal |
| 0x298a370 | 286 | `alloy_consensus::receipt::receipts::_::<impl serde_core::ser::Serialize for alloy_consensus::receipt::receipts::ReceiptWithBloom<T>>::serialize` | srv2 | equal |
| 0x2a8cc70 | 69 | `address_row_probe::row` | row4 | equal |
| 0x2b09720 | 2,121 | `hyper::proto::h2::client::conn_task::{{closure}}` | hytl2 | equal |
| 0x2eeeee0 | 286 | `core::slice::sort::stable::driftsort_main` | dedup8 | equal |
| 0x3da8ea0 | 922 | `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | sig4 | equal |
| 0x3dbea10 | 985 | `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | dedup4 | equal |
| 0x3dc7ab0 | 1,111 | `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | dedup4 | equal |
| 0x3dd4b20 | 922 | `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | sig4 | equal |
| 0x3ebf010 | 689 | `rayon::iter::plumbing::bridge_producer_consumer::helper` | rayon8 | equal |
| 0x41d4b30 | 305 | `rmp_serde::encode::write_named` | token4 | equal |
| 0x474a790 | 170 | `anyhow::error::object_drop` | savep4 | equal |
| 0x4c04870 | 1,993 | `rmp_serde::decode::Deserializer<R,C>::any_inner` | locus16 | equal |
| 0x51d4750 | 461 | `alloc::collections::btree::map::BTreeMap<K,V,A>::insert` | locus16 | equal |
| 0x51d8160 | 892 | `alloc::collections::btree::map::BTreeMap<K,V,A>::remove` | votes4 | equal |
| 0x51f7420 | 326 | `<core::option::Option<T> as core::fmt::Debug>::fmt` | clone2 | equal |
| 0x59acf10 | 809 | `<small_map::de::MapVisitor<K,V> as serde_core::de::Visitor>::visit_seq` | fire4 | equal |
| 0x59adf80 | 553 | `<small_map::de::MapVisitor<K,V> as serde_core::de::Visitor>::visit_seq` | fire4 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. Data constants, panic locations (path suffix, line and column), method
tables and jump tables agree, and a symbol has one address within a function. A called
function is marked "equal compiled body" when the same build's body of that symbol
equals the FDE at the called address outside its fields. The 174 marked "other function"
are listed with symbol, address and size only: they are calls whose compiled body
differs or is absent in that build.

Two kinds of panic location are not equal and are written down in
[targets.json](targets.json):

* 0x1e39250 names line 597 of `serde_json/src/de.rs` where the build names 570. The
  path and column are equal. The code is equal, so a neighbouring serde_json release
  with moved lines explains it.
* 0x235e980 and 0x2380b20 name `l1/src/spot_meta.rs:119:33`, twice each. The build
  names the harness file. The code around it is own code, inlined in the iterator.

## Inferences and limits

The settings are probe choices that reproduce the bytes. They do not give the unit
counts of the node's crates. Types in the labels are those of the harness, and a
function with the same body for another type would fit as well. That holds most for
the drops, `from_iter`, `driftsort_main`, `BTreeMap` methods and `Debug` of `Option`.
0x25fe820 and 0x51f7420 match one compiled body. Operand addresses are read from
#115. No link was attempted. No gate change.

Not matched: 0x59df940 and 0x59e5c30 (rayon `join_context` closures) are equal in code,
but #115 names crossbeam-deque `deque.rs:64:33` and the harness's version has 87:30,
so they are not registered.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates. The build keeps about
0.3 GB of objects per tree.

    p=research/work-items/RE-001-node115-harness-units
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/harness-units.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error, unless
targets.json states the location.
