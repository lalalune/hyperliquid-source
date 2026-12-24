# RE-001 #3929 · Node port accept drop, write_body drop, two iterator loops, bytes 1.11.1

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.
Second part of [RE-001-node115-bytes-1111](../RE-001-node115-bytes-1111/).

Four existing harnesses are built again with bytes 1.11.1, the release that fits the node's panic
locations, instead of 1.12.2. Only the manifests and lock files are new. The sources are used unchanged:

| Build | Sources | Codegen units |
| --- | --- | ---: |
| cache | [checkpoint hash cache](../RE-009-node115-checkpoint-hash-cache/) | 2 |
| accept | [node port accept](../RE-012-i3912-node-port-accept/) | 16 |
| reader | [gossip reader stack](../RE-012-node115-gossip-reader-stack/) | 2 |
| connect | [connect poll](../RE-012-node115-connect-poll/) | 2 |

## Observations

<!-- table -->
4 whole FDEs, 1,369 bytes. All 1,249 bytes outside 30 four-byte
relocation fields are equal and 1,260 are raw equal. 3 unwind records are
equal, the others differ as the table says.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x235ccf0 | 657 | `alloc::vec::Vec<T> as SpecFromIter<T, I>::from_iter, checkpoint hash cache build` | cache | equal except trailing padding |
| 0x2506ac0 | 144 | `core::iter::adapters::copied::Copied<I>::fold, certificate decision build` | reader | equal |
| 0x2a9dcd0 | 313 | `drop of the accept future of the node port listener` | accept | equal |
| 0x5b270c0 | 255 | `drop of the net_utils::tcp::asynchronous::Stream::write_body future` | connect | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those marked
"other function" are listed with symbol, address and size only.

Direct callers in the node: 0x2a9dcd0 from 0x2a9e0f0, 0x2a9fca0, 0x2ad5980 and 0x2ad6560;
0x5b270c0 from 0x5b279e0; 0x2506ac0 from 0x22bad90; 0x235ccf0 from 0x2a0db40 and 0x2a0e110.

## Inferences and limits

The labels are the types of the probes. The element types of 0x235ccf0 and 0x2506ac0 in the node are
not known: any type with the same size, alignment and copy would give the same code, and the callers of
0x235ccf0 are not matched. The unit counts are probe choices. The effect of the bytes release alone was not
separated from that of the unit count. Operand addresses are read from #115. No link was
attempted. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-bytes-1111-b
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/bytes-1111-b.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
