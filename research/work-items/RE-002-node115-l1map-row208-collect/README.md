RE-002 · L1Map row208 filter_map collect (issue 11390)
=====================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; addresses are ELF VAs,
ends exclusive.

Result
------

One rustc 1.95.0 function, `<Vec<T> as SpecFromIterNested<T, FilterMap<L1MapIter<u64, V>, F>>>::from_iter`, is
relocation-qualified against four complete #115 FDEs (shape 2ed291b618, 873 bytes each):

| start | end | raw-equal | caller (row208 constructor) |
|---|---|---|---|
| 0x3db5f20 | 0x3db6289 | 804 | 0x3bcb1f0 |
| 0x3dd2890 | 0x3dd2bf9 | 802 | 0x3bcbc80 |
| 0x5b8c720 | 0x5b8ca89 | 810 | 0x4d55500 |
| 0x5ba4e70 | 0x5ba51d9 | 810 | 0x4d55fa0 |

Total 3,492 bytes, 3,226 raw-equal; every byte outside the 18 relocation fields per body is equal
(`census.py`, `offline.log`). Both builds in `build.sh` give the same body.

Method and limits
-----------------

* Observed: each copy is called once, from an orderbook "L1Map from filtered 208-byte rows" constructor (0x3bcbc80 is
  a compiled window; 0x3bcb1f0, 0x4d55500 and 0x4d55fa0 are registered copies of it). The iterator is an enum whose
  dword tag 2 selects a VecDeque iterator of 224-byte (u64, V) rows; the other arm calls btree `Iter::next` out of line
  (0x37c8e10 or 0x513dd30). The filter_map check closure is called out of line (0x38de120 or 0x5944c30) and returns an
  Option of a 208-byte row with niche value 2 at +8. Initial capacity 4 (0x340 bytes).
* One compiled body is used for all four copies. 0x3db5f20 and 0x3dd2890 reach the same callees; 0x5b8c720 and
  0x5ba4e70 reach a second, distinct set. `census.py` checks that every one of the 18 relocation fields of each copy
  reaches the callee listed in `TARGETS` (btree next, check closure, memcpy, malloc, do_reserve_and_handle, alloc
  error, drop_in_place of the row and of Vec<row>, `_Unwind_Resume`). The two closures are not reconstructed or
  registered here.
* `Source` (216 bytes) and `Record` (200 bytes, collected as `(u64, Record)`) are layout models taken from
  RE-008-staking-row208-3bcbc80; field types are not established. L1Map and its iterator are the sources of
  RE-002-node115-l1map-keys-collect (`ext/`). `app/src/single_dex.rs` and the btree users in `app/src/rows.rs`
  (`tag_sum`, `u1`..`u12`) are company functions. With `project` in the same module as Source the extend loop inlines btree `Iter::next` and
  the body grows to 1,410 bytes; a scratch tree without the company functions gave 1,410 bytes at 8 units and no
  out-of-line instance at 3 and 4 (scratch probes, not committed; the committed sweep covers this tree only).
* Codegen units: 4 and 8 give the matching body; 2 and 3 leave no out-of-line from_iter; 5 and 16: see the sweep in `offline.log`.
* Not matched: shape 391ef7ed9b (0x23502e0, 0x23537f0, 1,195 bytes) is the same generic with element moves expanded
  into field copies and a different reserve callee; this probe does not produce it.

Reproduce
---------

    research/work-items/RE-002-node115-l1map-row208-collect/build.sh $TMPDIR/b208
    python3 research/work-items/RE-002-node115-l1map-row208-collect/census.py --write $TMPDIR/b208/a $TMPDIR/b208/b
    python3 research/work-items/RE-002-node115-l1map-row208-collect/census.py
    research/work-items/RE-002-node115-l1map-row208-collect/sweep.sh $TMPDIR/s208 2 3 4 5 8 16
