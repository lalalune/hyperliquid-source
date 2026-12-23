# RE-001 #3929 · Parallel scans that collect rows per user

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependency vendored-crates. Static comparison only.

The probe scans an `IndexMap` of users with rayon 1.10.0 and collects rows into a
vector. Its main binary reuses the scans of RE-007-i3912-scan-bridge-helpers unchanged
and adds two that give rows of 48 and 40 bytes. A second binary, `window_rows`, holds
the scan of the 48-byte rows as #115 does it.

## Observations

<!-- table -->
6 whole FDEs, 4,116 bytes. All 3,892 bytes outside 56 four-byte
relocation fields are equal and 3,906 are raw equal. 6 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x37c1d50 | 428 | `Map::try_fold over a map or queue of (u64, 64-byte value) entries` | u8 | equal |
| 0x3914880 | 701 | `rayon Producer::fold_with, windows of a user map to 48-byte rows` | u3 | equal |
| 0x3d9c150 | 862 | `rayon Vec::par_extend, 48-byte rows (user, Vec)` | u8 | equal |
| 0x3d9d170 | 769 | `rayon Vec::par_extend, 40-byte plain rows` | u8 | equal |
| 0x3db6290 | 642 | `Vec::from_iter of the kept (u64, 64-byte value) entries` | u8 | equal |
| 0x3ebda40 | 714 | `rayon bridge_producer_consumer::helper, 48-byte rows (user, Vec)` | u8 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those
marked "other function" are listed with symbol, address and size only.

0x3d9c150 (called by 0x44789d0) runs 0x3ebda40, whose leaves are 0x3914880. That fold
visits map entries of 152 bytes with a 20-byte key at 0x80. Each value starts with an
enum: a ring buffer of 72-byte elements, or a B-tree when the first word is the niche.
0x3db6290 collects, from either, the entries whose value has a non-zero word at 0x10,
and 0x37c1d50 is the search it calls for the next one. The key and the vector make the
48-byte row. The other entries are skipped, but a user without any still gets a row.

0x3d9d170 appends rows of 40 bytes without a drop and serves
0x3c6ddd0, which collects them into a map.

## Inferences and limits

The names in the probe are neutral: which account values these are, and what the word
at 0x10 counts, is not established. The 64-byte value starts with a 32-bit tag that has a
niche; `Option<u32>` is the simplest type with that layout. 0x37c1d50 is out of line
because the iterator passes a `map` first: `Map::try_fold` has no `#[inline]`, and
without a `map` the search is inlined in 0x3db6290. What that `map` does is unknown,
as it leaves no code. The rows of the main binary hold plain integers of the same size,
and the words of the 40-byte rows are not known either.

The codegen-unit counts 3 and 8 are probe choices. Operand addresses are read from #115.
No link was attempted. No gate change.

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
