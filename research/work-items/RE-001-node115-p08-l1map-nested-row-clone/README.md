# RE-001 node 115: row-clone closures of a VecDeque copy whose L1Map rows hold an inner L1Map

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the probe is compiled, never run, and
the node is read as bytes.

**Result.** Two probe programs compiled with Rust 1.95.0 at eight codegen units emit two functions that equal three
complete .eh_frame FDEs of node 115 that had no registered window: 766 bytes. Every byte outside the relocation fields
is equal, and the comparison resolves every operand. The windows are registered in
`research/byte-windows/dep-rust-core-l1map-nested-row-clone.json`.

| Start | Bytes | Function | Row stand-in (key => value) | Calls |
| --- | ---: | --- | --- | --- |
| `0x561c3e0` | 256 | `<&mut F as FnMut>::call_mut`, the per-row clone closure of `VecDeque::clone` | `u64 => Inner(u8, L1Map<u64, u64>)` (0x30 rows) | BTreeMap `clone_subtree` `0x521f930`, `VecDeque::clone` `0x582d7b0` |
| `0x561e560` | 256 | the same compiled body | as above, other inner map type | `0x522d510`, `0x584a2e0` |
| `0x561f000` | 254 | `call_mut`, as above | `u64 => Inner(L1Map<u64, u64>, Bytes<12>)` (0x38 rows; probe `l1map_copies_nested_row_b12.rs`) | `0x523c910`, `0x5842a30` |

The closure reads the u64 key at +0, the flag byte at +0x28 and the inner map at +8. The inner map is the L1Map
enum: a `VecDeque` (cap, ptr, head, len) when small, and when large a `BTreeMap` (root, height, len) behind
the cap niche 0x8000000000000000. An empty large map is written without a call. The two copies differ only in the
inner clone callees, so their inner map types differ; `0x561e560` reuses one compiled body and its call fields were
resolved from the node. Each copy is called four times from a registered `VecDeque::clone` row copy of
[RE-001-node115-alt-l1map-wrapped-copies](../RE-001-node115-alt-l1map-wrapped-copies/README.md) (`0x584c010` and
`0x584cdf0`); `0x561f000` from `0x583c050` of the same packet. Both probes also reproduce
the BTreeMap `clone_subtree` at `0x52346e0`; `rebuild.py` leaves it out (LEFT_TO_OTHERS) because rust-alloc-p05 registers
it. The windows are tagged `component: foundation`, `dependency: rust-core`: library code from core and
alloc. Not first-party credit.

## What fixes the row

- The flag is cloned before the map: the node loads the byte at +0x28 before the inner clone call. A struct that
  declares the flag first (`Inner(u8, L1Map)`) gives that order; `Inner(L1Map, u8)` and the tuple
  `(L1Map, u8)` load it after the call (normalized ratios 0.554 and 0.512 in scratch builds, not kept). `bool`
  in place of `u8` gives the same body.
- At six units the closure is inlined into `VecDeque::clone`; scratch sweeps outlined it at 4, 8 and 16 units, and 8
  gives the node body. The kept controls are in `offline.log`.

## Method

`rebuild.py` is the try-folds packet script with one addition: it names the closure family `call_mut`. It imports
`RE-001-node115-alt-l1map-ops/rebuild.py` and the comparison of the rows packet, and the discovery skips every FDE
another packet registers. `register.py` writes the shard and pins the digests. `offline.log` holds the commands
and their output.

## Unknowns

- The row types are layout stand-ins: the match fixes the row size, the field offsets, the flag-first clone order and
  the inner map shape, not the type names. The inner key and value types of both copies are unknown.
- Who owns these rows is not established.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-p08-l1map-nested-row-clone/rebuild.py --build /tmp/nested-row-clone --write --discover
python3 -B research/work-items/RE-001-node115-p08-l1map-nested-row-clone/rebuild.py
python3 -B research/work-items/RE-001-node115-p08-l1map-nested-row-clone/register.py
python3 -B -m unittest tests.test_p08_l1map_nested_row_clone_115
```
