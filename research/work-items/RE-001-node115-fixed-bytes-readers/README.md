# RE-001 #3929 · Reading fixed-size byte strings from JSON text

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependency vendored-crates. Static comparison only.

The harness reads alloy-primitives 1.7.3 `FixedBytes<N>` with serde_json 1.0.152.

## Observations

<!-- table -->
5 whole FDEs, 6,534 bytes. All 5,930 bytes outside 151 four-byte
relocation fields are equal and 5,980 are raw equal. 5 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x26931a0 | 1,039 | `alloy-primitives FixedBytes<8> FixedVisitor::visit_seq for serde_json SeqAccess<StrRead>` | u5 | equal |
| 0x2694310 | 448 | `alloy-primitives FixedBytes<256> FixedVisitor::visit_seq for serde_json SeqAccess<StrRead>` | u5 | equal |
| 0x298cb50 | 1,738 | `alloy-primitives FixedBytes<8> deserialize for serde_json Deserializer<StrRead>` | u3 | equal |
| 0x3d41860 | 1,658 | `alloy-primitives FixedBytes<256> deserialize for serde_json Deserializer<StrRead>` | u2 | equal |
| 0x3d42560 | 1,651 | `alloy-primitives FixedBytes<8> deserialize for serde_json Deserializer<StrRead>` | u2 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those
marked "other function" are listed with symbol, address and size only.

#115 holds two copies of the 8-byte reader. 0x3d42560 calls the sequence visitor
0x3d44760, which passes a pointer to the I/O error's drop. 0x298cb50 calls 0x26931a0,
which passes the loaded value, and so does 0x2694310, the 256-byte visitor that
0x298da80 calls. RE-002-node115-vendored-p16-fixedbytes-seq compares 0x3d44760 and its
neighbours. The two copies also call different copies of the serde_json functions.

## Inferences and limits

The two groups look like two crates that read the same types. In the harness the first
form needs 2 codegen units, 0x298cb50 needs 3 and the visitors with the loaded value
need another set of readers at 5; these are probe choices, not unit counts of the node.
The other types read in `others.rs` only keep serde_json functions separate. The input
type `StrRead` follows from the option byte at 0x48 of the deserializer, which is at 0x38
with `SliceRead`; the two visitors do not show it themselves, only through a caller. Operand addresses are read from #115. No link was
attempted. No gate change.

Not matched: 0x298da80 (1,732 bytes), the 256-byte reader next to 0x298cb50. Four bytes
differ: two overlapping 4-byte stores come in the opposite order.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-fixed-bytes-readers
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/fixed-bytes-readers.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
