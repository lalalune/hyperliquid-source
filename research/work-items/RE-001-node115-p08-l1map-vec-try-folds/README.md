# RE-001 node 115: VecDeque fold and try_fold helpers of three ring copies (L1Map Vec row and two Copy rows)

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the probe is compiled, never run, and
the node is read as bytes.

**Result.** Six probe programs compiled with Rust 1.95.0 at six codegen units emit nine functions that equal eleven
complete .eh_frame FDEs of node 115 that had no registered window: 5,439 bytes. Every byte outside the relocation
fields and the exception tables is equal, and the comparison resolves every operand. The windows are registered in
`research/byte-windows/dep-rust-core-l1map-vec-try-folds.json`.

| Start | Bytes | Function | Row stand-in (key => value) | Probe |
| --- | ---: | --- | --- | --- |
| `0x4fe0900` | 459 | `<Cloned<vec_deque::Iter<Row>>>::try_fold` (`clone_try_fold`) in `VecDeque::write_iter_wrapping` | `Bytes<12> => Vec<E>` (0x28 rows; per-row call to `Vec::clone` 0x5b43ab0) | `l1map_copies_vec_try_folds.rs` |
| `0x4fdf070` | 459 | the same compiled body | as above, but the node calls `0x5b45200`, a `Vec::clone` with 0x20-byte elements | `l1map_copies_vec_try_folds.rs` |
| `0x4fde630` | 327 | `Cloned::try_fold`, as above | `() => (Words<3>, f64, Bytes<12>)` (0x30 Copy rows) | `l1map_copies_f64_row_folds.rs` |
| `0x4fcf190` | 356 | `Cloned::fold` in `VecDeque::write_iter_wrapping` | as above | `l1map_copies_f64_row_folds.rs` |
| `0x4fdfc90` | 352 | `Cloned::try_fold` | `() => (Words<2>, f64, Bytes<12>, Bytes<12>)` (0x30 Copy rows) | `l1map_copies_two_b12_row_folds.rs` |
| `0x4fd5f00` | 381 | `Cloned::fold` | as above | `l1map_copies_two_b12_row_folds.rs` |
| `0x4fe18f0` | 783 | `Cloned::try_fold` | `u64 => Inner(u8, L1Map<u64, u64>)` (0x30 rows; inner clones `0x521f930`, `0x582d7b0`) | `l1map_copies_nested_row.rs` |
| `0x4fdce00` | 783 | the same compiled body | as above, inner clones `0x522d510`, `0x584a2e0` | `l1map_copies_nested_row.rs` |
| `0x4fe0e50` | 787 | `Cloned::try_fold` | `u64 => Inner(L1Map<u64, u64>, Bytes<12>)` (0x38 rows; inner clones `0x523c910`, `0x5842a30`) | `l1map_copies_nested_row_b12.rs` |
| `0x4fe0150` | 370 | `Cloned::try_fold` | `u64 => (Words<6>, (u64, u64), f64)` (0x50 Copy rows) | `l1map_copies_w6_pair_f64_row_folds.rs` |
| `0x4fd3a20` | 382 | `Cloned::fold` | as above | `l1map_copies_w6_pair_f64_row_folds.rs` |

The callers of the first two, `0x584bc80` and `0x5850900`, are registered `VecDeque::clone` / L1Map row clones;
each also calls the `Cloned::fold` windows `0x4fd08d0` / `0x4fd3220` of
[RE-001-node115-p08-l1map-ring-folds](../RE-001-node115-p08-l1map-ring-folds/README.md). `0x4fdf070` reuses one
compiled body for a copy with a different callee; its call fields were resolved from the node. Each Copy-row pair is
called from one function: `0x4fde630` and `0x4fcf190` from the function at `0x583cd00`, `0x4fdfc90` and
`0x4fd5f00` from the function that contains `0x5852edf`. Who owns those rows is not established. The nested-row pair is called from the registered
`VecDeque::clone` copies `0x584c010` (`0x4fe18f0`) and `0x584cdf0` (`0x4fdce00`), which also call the row-clone closures of
[RE-001-node115-p08-l1map-nested-row-clone](../RE-001-node115-p08-l1map-nested-row-clone/README.md); `0x4fdce00` reuses
one compiled body and its call fields were resolved from the node. `0x4fe0e50` is called from the registered copy
`0x583c050`. The probes also reproduce the BTreeMap `clone_subtree` at `0x52346e0`; `rebuild.py` leaves it out
(LEFT_TO_OTHERS) because rust-alloc-p05 registers it. The windows are
tagged `component: foundation`, `dependency: rust-core`: library code from core. Not first-party credit.

## Reading a Copy row from the code

In these folds a field that is a primitive (`u64`, `f64`) is cloned by a typed load, which LLVM schedules
before the closure body. A field that is a `Copy` aggregate (`Words<N>`, `Bytes<N>`) is cloned by
`*self`, a memcpy that LLVM forwards from the source row to the destination slot, so its loads come after the
destination address and alternate with the stores. The 0x30 rows of `0x4fde630` load only the f64 at +0x18 early,
and copy +0 (16 bytes), +0x10 (8) and +0x20 (8 + 4) late: a 24-byte aggregate, the f64 and a 12-byte aggregate.
Sixteen grid probes with primitives or single aggregates in other positions all gave one non-matching body
(normalized ratio 0.570), and nesting the f64 in an inner tuple gave 0.51 to 0.79; only the flat row above gives the
node body. Rows of derived-`Clone` (non-`Copy`) structs are not outlined at all at six units. These grid
results came from scratch builds that are not kept as evidence; the kept evidence is the packet build in
`offline.log`.

## Codegen units

The first program is the `l1map_copies_rings_vec.rs` probe of the ring-folds packet under another package name, with
`codegen-units = 6`. At one unit (the ring-folds packet) LLVM inlines this `try_fold` into `VecDeque::clone`. At
2, 3, 4, 5, 7, 9 and 12 units it outlines the inner `vec_deque::Iter::try_fold` instead, which loads the iterator
before the closure (normalized-instruction ratio 0.982 against `0x4fe0900`). Those sweep results came from scratch
builds that are not kept as evidence. The six-unit build gives the node form; it also reproduces the `Cloned::fold`
bodies of the ring-folds packet. We do not know how many units node 115 used; we only know that this setting
reproduces these bodies. The two Copy-row programs are less sensitive: at one unit they already give both `Cloned::fold` bodies
(`0x4fcf190`, `0x4fd5f00`) and at two units all four Copy-row functions; the `Vec`-row `try_fold` bodies come
only from the six-unit build (`offline.log`, controls of 2026-12-23). The nested-row probe was added after those
controls; its own controls are in the nested-row-clone packet (at one unit no function matches; at eight units the
call_mut closures match instead). A copy of the packet built under a different directory gave a byte-identical binary
(`offline.log`).

## Method

`rebuild.py` is the ring-folds packet script: it imports `RE-001-node115-alt-l1map-ops/rebuild.py` and the
comparison of the rows packet, and the discovery skips every FDE another packet registers. `register.py` writes the
shard and pins the digests. `offline.log` holds the commands and their output.

## Unknowns

- For the Copy rows only the split into primitive and aggregate fields and their offsets is fixed; whether an
  aggregate is an array, a byte string or a Copy struct is not.
- The row types are layout stand-ins. A match fixes the row size, field layout and call shape, not the real type
  names. `E` (0x148 bytes) and the 0x20-byte element of `0x5b45200` are unknown.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-p08-l1map-vec-try-folds/rebuild.py --build /tmp/vec-try-folds --write --discover
python3 -B research/work-items/RE-001-node115-p08-l1map-vec-try-folds/rebuild.py
python3 -B research/work-items/RE-001-node115-p08-l1map-vec-try-folds/register.py
python3 -B -m unittest tests.test_p08_l1map_vec_try_folds_115
```

## The 0x50 row (added 2026-12-23)

`0x4fe0150` and `0x4fd3a20` copy 0x50-byte rows: the key at 0 and the f64 at 0x48 are loaded as scalars before the
destination is computed, and the 64 bytes between them as four 16-byte loads stored in the order +0x28, +0x18, +0x8,
+0x38. A 48-byte array followed by a `(u64, u64)` pair gives exactly that: the pair is a scalar pair, not an array.
Earlier scratch builds with only arrays in the middle (`Words<8>`, `(Words<6>, Words<2>)`, 4+4, 2+2+2+2 and other
splits) reached at best 0.92 of the instructions; a scratch grid of six layouts mixing pairs and arrays gave this one
alone at zero differing lines (not kept). The command and output of the packet build are in `offline.log`.

