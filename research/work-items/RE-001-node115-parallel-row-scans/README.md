# RE-001 #3929 · Parallel scans that collect rows per user

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependency vendored-crates. Static comparison only.

The probe scans an `IndexMap` of users with rayon 1.10.0 and collects rows into a
vector. It reuses the scans of RE-007-i3912-scan-bridge-helpers unchanged and adds two
that give rows of 48 and 40 bytes.

## Observations

<!-- table -->
3 whole FDEs, 2,345 bytes. All 2,185 bytes outside 40 four-byte
relocation fields are equal and 2,195 are raw equal. 3 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x3d9c150 | 862 | `rayon Vec::par_extend, 48-byte rows (user, Vec)` | probe | equal |
| 0x3d9d170 | 769 | `rayon Vec::par_extend, 40-byte plain rows` | probe | equal |
| 0x3ebda40 | 714 | `rayon bridge_producer_consumer::helper, 48-byte rows (user, Vec)` | probe | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those
marked "other function" are listed with symbol, address and size only.

0x3d9c150 calls 0x3ebda40 and appends the parts it returns. It drops the rows that are
left over: each holds a vector of 72-byte elements without a drop of their own. Its
caller is 0x44789d0. 0x3d9d170 appends rows of 40 bytes without a drop and serves
0x3c6ddd0, which collects them into a map.

## Inferences and limits

That the rest of the 48-byte row is a 20-byte user is an assumption of the probe. The
type of the 72-byte elements and the words of the 40-byte rows are not known; the
probe uses plain integers of the same size and alignment. The closures are stand-ins,
because the scan itself is in the fold that 0x3ebda40 calls (0x3914a80, not compared).
The codegen-unit count 8 is a probe choice. Operand addresses are read from #115. No
link was attempted. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-parallel-row-scans
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/parallel-row-scans.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
