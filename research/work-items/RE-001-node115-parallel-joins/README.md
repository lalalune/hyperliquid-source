# RE-001 #3929 · Parallel joins over user rows

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependency vendored-crates. Static comparison only.

The probe collects one row per user of an `IndexMap` with rayon 1.10.0 and rayon-core
1.12.1. The scans of RE-007-i3912-scan-bridge-helpers are reused unchanged. Two binaries
differ only in the size of the elements that a row holds. A third consumes a list of ids.

## Observations

<!-- table -->
5 whole FDEs, 5,729 bytes. All 5,201 bytes outside 132 four-byte
relocation fields are equal and 5,229 are raw equal. 4 unwind records are
equal, the others differ as the table says.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x2a03d80 | 297 | `rayon vec::IntoIter::drive_unindexed over 8-byte ids` | u4 | equal except trailing padding |
| 0x544d9f0 | 1,358 | `rayon_core join_context closure on a worker, 48-byte rows with vectors of 152-byte elements` | u3 | equal |
| 0x544e4b0 | 1,358 | `rayon_core join_context closure on a worker, 48-byte rows with vectors of 16-byte elements` | u3 | equal |
| 0x544ea00 | 1,358 | `rayon_core join_context closure on a worker, 48-byte rows with vectors of 152-byte elements` | u3 | equal |
| 0x5450760 | 1,358 | `rayon_core join_context closure on a worker, 48-byte rows with vectors of 16-byte elements` | u3 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those
marked "other function" are listed with symbol, address and size only. Of a thread-local operand only its offset from the
thread pointer in #115 is recorded.

The four closures are the second half of `rayon_core::join::join_context`: they push one
half of the split to the worker's queue, run the other half, and pop or steal until the
first is done. They differ in the function run, the stored job and the size of the row
elements that the unwind path frees: 152 bytes at 0x544d9f0 and 0x544ea00, 16 bytes at
0x544e4b0 and 0x5450760. Each is called by the bodies of `StackJob::execute` for a
stolen and a cold job, and by one `bridge_producer_consumer::helper` (0x5b3cdf0,
0x5b389b0, 0x5b359e0, 0x5b3aea0), which is not compared here.

0x2a03d80 is called at 0x231e184. It drains a vector of 8-byte elements into the
bridge and frees its buffer.

The panic location in the queue resize names line 64, column 33 of crossbeam-deque's
`deque.rs`. Version 0.8.5 has that expression there and 0.8.8 does not.

## Inferences and limits

A row is a 20-byte key and a vector, 48 bytes. The element type is known only by its
size, so the probe uses an id and an array of words. The functions run inside the join are
stand-ins, and so is the closure of the id scan.

The codegen-unit counts 3 and 4 are probe choices. The number of scans compiled
together decides which list drops stay out of line. A binary with only the two scans gives
closures of the same size that are not equal. Operand addresses are read from #115. No link
was attempted. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-parallel-joins
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/parallel-joins.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
