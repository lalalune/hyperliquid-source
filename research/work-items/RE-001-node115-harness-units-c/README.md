# RE-001 #3929 · Committed harnesses at other cargo features and codegen-unit counts

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependencies vendored-crates and rust-core. Static comparison only.

This continues [RE-001-node115-harness-units-b](../RE-001-node115-harness-units-b/). Here the
[transaction JSON harness](../RE-002-i11389-reth115-tx-signed-json/) is also built with other
sets of its own cargo features, because each feature adds or removes callers of the same
readers. [plan.tsv](plan.tsv) lists the six settings. No harness source is changed.

## Observations

<!-- table -->
10 whole FDEs, 12,056 bytes. All 10,964 bytes outside 273 four-byte
relocation fields are equal and 10,996 are raw equal. 10 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x1591720 | 3,615 | `<&mut serde_json::de::Deserializer<R> as Deserializer>::deserialize_any, tagged content` | signed3 | equal |
| 0x17061f0 | 3,615 | `<&mut serde_json::de::Deserializer<R> as Deserializer>::deserialize_any, tagged content` | signed3 | equal |
| 0x18117e0 | 717 | `<alloy_eips::eip4895::_::<impl serde_core::de::Deserialize for alloy_eips::eip4895::Withdrawal>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq` | archive4 | equal |
| 0x211c460 | 633 | `<serde::private::de::content::ContentDeserializer<E> as serde_core::de::Deserializer>::deserialize_identifier` | signed3 | equal |
| 0x23092e0 | 270 | `core::ptr::drop_in_place<node115_archive_block::wire::BlockBodyWire>` | archive4 | equal |
| 0x26831d0 | 408 | `<serde_core::de::impls::<impl Deserialize for alloc::vec::Vec<T>>::deserialize::VecVisitor<T> as Visitor>::visit_seq` | pack6 | equal |
| 0x3d42f10 | 639 | `alloy_primitives::signature::sig::signature_serde::<impl serde_core::ser::Serialize for alloy_primitives::signature::sig::Signature>::serialize` | encode4 | equal |
| 0x43c3e10 | 379 | `ruint::support::serde::<impl serde_core::ser::Serialize for ruint::Uint<_,_>>::serialize` | value2 | equal |
| 0x43c4270 | 298 | `ruint::support::serde::<impl serde_core::ser::Serialize for ruint::Uint<_,_>>::serialize` | value2 | equal |
| 0x43c4800 | 1,482 | `ruint::support::serde::<impl serde_core::de::Deserialize for ruint::Uint<_,_>>::deserialize` | text4 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. Data constants, panic locations (path suffix, line and column) and jump
tables agree. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those marked
"other function" are listed with symbol, address and size only.

Version of serde_json: 0x1591720, 0x17061f0 and 0x43c4800 name lines of `serde_json/src/de.rs`
and `serde_json/src/read.rs`. With the harness's 1.0.157 both files give other lines
(de.rs 1552 and 1563, read.rs 597; the node has 1434, 1445 and 570), with 1.0.154 only read.rs does.
With 1.0.152 all agree. Code bytes are the same with each version. [json152](json152/Cargo.toml) is
the harness's manifest with serde_json 1.0.152 and paths to the same sources. This excludes
1.0.154 and 1.0.157 for these three. It does not exclude 1.0.153, which was not available here,
or a changed copy, since the node's path is `z_vendor/serde_json`.

## Inferences and limits

The settings are probe choices that reproduce the bytes. They do not give the features or unit
counts of the node's crates. Types in the labels are those of the harness, and a
function with the same body for another type would fit as well. Operand addresses are
read from #115. No link was attempted. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-harness-units-c
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/harness-units-c.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
