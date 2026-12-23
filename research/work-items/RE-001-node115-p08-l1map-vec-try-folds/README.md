# RE-001 node 115: VecDeque try_fold helpers of an L1Map (12-byte key, Vec) ring copy

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the probe is compiled, never run, and
the node is read as bytes.

**Result.** One probe program compiled with Rust 1.95.0 at six codegen units emits one function that equals two
complete .eh_frame FDEs of node 115 that had no registered window: 918 bytes. Every byte outside the relocation fields
and the exception tables is equal, and the comparison resolves every operand. The windows are registered in
`research/byte-windows/dep-rust-core-l1map-vec-try-folds.json`.

| Start | Bytes | Function | Row stand-in (key => value) |
| --- | ---: | --- | --- |
| `0x4fe0900` | 459 | `<Cloned<vec_deque::Iter<Row>>>::try_fold` (`clone_try_fold`) in `VecDeque::write_iter_wrapping` | `Bytes<12> => Vec<E>` (0x28 rows; per-row call to `Vec::clone` 0x5b43ab0) |
| `0x4fdf070` | 459 | the same compiled body | as above, but the node calls `0x5b45200`, a `Vec::clone` with 0x20-byte elements |

The callers, `0x584bc80` and `0x5850900`, are registered `VecDeque::clone` / L1Map row clones; each also calls the
`Cloned::fold` windows `0x4fd08d0` / `0x4fd3220` of
[RE-001-node115-p08-l1map-ring-folds](../RE-001-node115-p08-l1map-ring-folds/README.md). `0x4fdf070` reuses one
compiled body for a copy with a different callee; its call fields were resolved from the node. The windows are tagged
`component: foundation`, `dependency: rust-core`: library code from core, used by L1Map. Not first-party credit.

## Codegen units

The program is the `l1map_copies_rings_vec.rs` probe of the ring-folds packet under another package name, with
`codegen-units = 6`. At one unit (the ring-folds packet) LLVM inlines this `try_fold` into `VecDeque::clone`. At
2, 3, 4, 5, 7, 9 and 12 units it outlines the inner `vec_deque::Iter::try_fold` instead, which loads the iterator
before the closure (normalized-instruction ratio 0.982 against `0x4fe0900`). Those sweep results came from scratch
builds that are not kept as evidence. The six-unit build gives the node form; it also reproduces the `Cloned::fold`
bodies of the ring-folds packet. We do not know how many units node 115 used; we only know that this setting
reproduces these bodies. A copy of the packet built under a different directory gave a byte-identical binary
(`offline.log`).

## Method

`rebuild.py` is the ring-folds packet script: it imports `RE-001-node115-alt-l1map-ops/rebuild.py` and the
comparison of the rows packet, and the discovery skips every FDE another packet registers. `register.py` writes the
shard and pins the digests. `offline.log` holds the commands and their output.

## Unknowns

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
