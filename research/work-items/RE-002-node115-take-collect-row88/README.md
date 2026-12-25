# RE-002 #11390 · in-place take collect of 88-byte rows (0x2eea5d0)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

`uestion: what is the 308-byte function at 0x2eea5d0, whose earlier part-list label
(`<Vec<u8> as BufMut>::put_slice`) came from a neighbouring symbol?

## Result

It is `alloc::vec::in_place_collect::from_iter_in_place` for `vec::IntoIter<T>.take(n)` collected back into
`Vec<T>`, with 88-byte `T`. One rustc 1.95.0 body, from two identical builds, is relocation-qualified
against the complete FDE 0x2eea5d0..0x2eea704: 308 bytes, 288 raw-equal, and all 5 relocation fields reach the
recorded destinations ([census.json](census.json)). One new window. It is upstream `alloc` code with a
`rust-alloc` dependency tag, under `foundation` because the owner is unknown. No gate changes.

## Observations (from the #115 bytes)

- The loop reads the `Take` count at iterator +0x20, copies 0x58-byte elements in place, and divides the
  written byte count by 88 (`imul 0x2e8ba2e8ba2e8ba3`).
- Then comes inlined `forget_allocation_drop_remaining`: the iterator is reset to dangling 8 and
  `drop_in_place::<[T]>` (0x2ee8820, 934 B, already registered) is called on the rest. The
  `IntoIter` drop on the normal path folds away.
- The cleanup pad calls the destination guard drop 0x2ee7920 (already registered), the `Take<IntoIter<T>>`
  drop 0x2ee76e0 (128 B, not matched here), `_Unwind_Resume`, and `panic_in_cleanup` through GOT slot 0x64df4c0.
- Only one direct caller: 0x2f10640 (1,127 B, no owner in owners.tsv.gz).
- 0x2ee8820 shows the element layout: a niche at +0 selects a `Vec` of 32-byte items or a `BTreeMap` at +8
  whose nodes are 0x170/0x1d0 bytes (keys plus values 32 bytes). There are no per-entry drops.

## Inferences and limits

- `Row` in [app/src/main.rs](app/src/main.rs) is a layout model built from that drop: `enum E { A(Vec<[u64; 4]>),
  B(BTreeMap<u64, [u64; 3]>) }` and 56 bytes of words. The real type is unknown. This body depends only on
  the size, the alignment, and the slice drop staying out of line.
- Build devices, not #115 claims: `take_rows2` (a second caller of the same instance), `map_rows` (a second
  consumer of the map, so that `BTreeMap` drop is inlined into the row drop) and the padding modules `fil0`/`fil1`
  (they only move codegen-unit borders).
- Codegen-unit sweep ([sweep.sh](sweep.sh), in offline.log): only 3 units give the 308-byte body. 1 unit gives
  305 bytes (the sret pointer is no longer returned in RAX), and 2, 4, 5, 8 and 16 units give 637, 251, 255,
  320 and 320 bytes.
- The 0x2ee76e0 drop is 115 bytes in this build against 128 bytes in #115. It stays open.
- LSDA and unwind metadata are not compared here (bulk unwind run).

## Evidence

- Change types: non-ui
- Proof of change: [census.json](census.json) and [bodies.bin](bodies.bin), one new window.
- Test results: [test_take_collect_row88_115.py](../../../tests/test_take_collect_row88_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0, tikv-jemallocator 0.6.0. No captured code was run.

## Reproduce from repository root

```
research/work-items/RE-002-node115-take-collect-row88/build.sh $TMPDIR/btc
python3 research/work-items/RE-002-node115-take-collect-row88/census.py --write $TMPDIR/btc/a $TMPDIR/btc/b
python3 research/work-items/RE-002-node115-take-collect-row88/census.py
research/work-items/RE-002-node115-take-collect-row88/sweep.sh $TMPDIR/stc 1 2 3 4 5 8 16
```
