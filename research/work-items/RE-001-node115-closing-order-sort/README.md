# RE-001 #3929 · Sort of orders that puts closing orders last

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependency rust-core. Static comparison only.

[probe/](probe/) is an independent source for one `sort_by_key` over 40-byte order
rows. Its standard-library bodies equal nine FDEs of #115: the two copies of one stable
sort, the four helpers they share, and the insertion sort of another crate that calls it.

## Observations

<!-- table -->
9 whole FDEs, 32,027 bytes. All 30,739 bytes outside 322 four-byte
relocation fields are equal and 30,748 are raw equal. 9 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x26c9440 | 2,185 | `core::slice::sort::shared::smallsort::insertion_sort_shift_left (orders, closing ones last)` | u2 | equal |
| 0x4e68920 | 1,022 | `core::slice::sort::shared::pivot::median3_rec (orders, closing ones last)` | u2 | equal |
| 0x4e86260 | 6,129 | `core::slice::sort::stable::quicksort::quicksort (orders, closing ones last)` | u2 | equal |
| 0x4e98260 | 6,129 | `core::slice::sort::stable::quicksort::quicksort (orders, closing ones last)` | u2 | equal |
| 0x4f53680 | 6,134 | `core::slice::sort::stable::drift::sort (orders, closing ones last)` | u3 | equal |
| 0x4f9e290 | 6,134 | `core::slice::sort::stable::drift::sort (orders, closing ones last)` | u3 | equal |
| 0x53dd510 | 962 | `core::slice::sort::shared::smallsort::insert_tail (orders, closing ones last)` | u2 | equal |
| 0x53de0e0 | 1,659 | `core::slice::sort::shared::smallsort::sort4_stable (orders, closing ones last)` | u2 | equal |
| 0x541a110 | 1,673 | `core::slice::sort::shared::smallsort::small_sort_general_with_scratch (orders, closing ones last)` | u2 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides: constants, the `indexmap` and `core` panic locations, imports and called
functions. The called
functions have an equal compiled body in the same build, among them the lookups
0x446bcd0 (253 bytes), 0x4716be0, 0x3ee6740 and 0x4717440 that other packets already
hold. The one exception is `drift::sort`, called by the quicksorts. It is equal in the
other of the two builds. The account for an unknown user at 0x64fda80 is equal as data,
but its initializer 0x44e9f40 is not reproduced.

What the code fixes about the key:

* A row holds a price at +0, an asset at +8, a size at +0x10, a word that is not read
  at +0x18 and a one-byte side at +0x20.
* The key is a pair. The first part is true if the size is at most the absolute
  position of the user in that asset and `(position > 0) != (side == 0)`. The second is
  `Option<u64>`: price times size, or `None` if the product overflows or is above
  `i64::MAX - 1`.
* The position comes from an `IndexMap` with a 20-byte key at +0x60 of the state and
  then from a map that is a sorted deque or a tree. The key bytes are hashed without a
  length.
* The user is a reference that the key function copies for every lookup.

So orders that would only close a position come last, and each group is sorted by
rising notional, with an unusable product first. `cargo test` in the probe checks this
on its own rows.

## Inferences and limits

Names, and the reading of the fields as price, size and side, are inferred from the
arithmetic. The product is computed after the position lookup and the fields are read
in the order asset, price, side, size: other orders gave other register use. #115 has
two copies of the sort, so the probe has two functions with the same body.

0x26c9440 is the insertion sort that 0x2c3f5e0 uses for up to 20 rows. For more rows
that function calls 0x4f3a500, the `driftsort_main` that 0x55988f0 also uses. rustc
gives this result for a sort in an `#[inline]` function that a second crate calls: the
second crate makes its own small functions, but `#[inline(never)]` ones such as
`driftsort_main` are taken from the first crate. The crates `shared` and `uses` of the
probe do that, and nothing simpler gave a separate insertion sort with its helper
inlined. So the 0x2c3f5e0 code is probably in another crate than 0x55988f0, and the sort
is probably in an inlined or generic function.

The unit counts are probe choices. At 2 units of the `sorts` crate `drift::sort` keeps
the merge as a call, and at 3 `median3_rec` differs, so [build.sh](build.sh) builds
both. The `state` crate has one unit per module, because the lookups must stay
separate calls. The three `mixed` sorts and the unused methods of `State` only
keep shared helpers from being inlined into one caller. indexmap 2.10.0 and hashbrown
0.15.2 are the versions of the vendored copies. Operand addresses are read from #115.
No link was attempted. No gate change.

The copies are used by 0x5594f60 through `driftsort_main` at 0x4f3dbf0, and by
0x55988f0 and 0x2c3f5e0 through 0x4f3a500. Those callers are not covered here.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-closing-order-sort
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/closing-sort.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
