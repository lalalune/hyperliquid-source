# RE-001 node 115: VecDeque ring folds of L1Map copies

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** One probe program compiled with Rust 1.95.0 emits two functions. Each equals a complete .eh_frame FDE of
node 115 that had no registered window. Together they cover 887 bytes. Every byte outside the 4 relocation fields and
both exception tables are equal, and the comparison resolves every operand. The two windows are newly registered in
`research/byte-windows/dep-rust-core-l1map-ring-folds.json`.

| Start | Bytes | Function | Row stand-in (key => value) |
| --- | ---: | --- | --- |
| `0x4fd1610` | 396 | `<Cloned<vec_deque::Iter<Row>>>::fold` into `VecDeque::write_iter` | `(Bytes<20>, u64) => Words<9>` (0x68 rows) |
| `0x4fd4370` | 491 | the same, other row | `(i32, u32, u32) => Words<8>` (0x50 rows) |

Their callers, `0x582e140` and `0x584eb40`, are registered L1Map row clones. The windows are tagged
`component: foundation`, `dependency: rust-core`: the code is library code from core and alloc, used by L1Map.

## Codegen units

These folds take the node's form only when the program is built with **one codegen unit** (`codegen-units = 1` in
`Cargo.toml`), and only when `VecDeque::clone` is reached from `L1Map::clone` (the `copies!` macro of the
alt-l1map-ops packet). `offline.log` has the negative control: the same program at 16 codegen units gives
0 matches. We do not know if node 115 was built with one unit everywhere. We only know that this setting reproduces
these two bodies.

## Method

`rebuild.py` imports `RE-001-node115-alt-l1map-ops/rebuild.py` and, through it, the comparison of the rows packet.
It changes the probe directory to this packet and leaves out the FDEs that the ops packet records. The probe program
`src/bin/l1map_copies_rings.rs` uses `l1_map.rs` of the insert packet and `layouts.rs` of the ops packet, both
unchanged. `register.py` writes the shard and pins the digests. `offline.log` holds the commands and their output.

## Negative results

- A grid of 812 key and value stand-ins (14 keys, 58 values, built the same way at one codegen unit) matched no other
  ring fold of p08 (`0x4fcf190` to `0x4fe3110`). Those rows need other field layouts or clone calls. This grid
  is not kept in the packet. It is described here only, as a lead and not as evidence.

## Unknowns

- The row types are layout stand-ins. A match fixes the row size and field layout, not the real type names.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-p08-l1map-ring-folds/rebuild.py --build /tmp/ring-folds --write --discover
python3 -B research/work-items/RE-001-node115-p08-l1map-ring-folds/rebuild.py
python3 -B research/work-items/RE-001-node115-p08-l1map-ring-folds/register.py
python3 -B -m unittest tests.test_p08_l1map_ring_folds_115
```
