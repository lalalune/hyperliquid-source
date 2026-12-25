# RE-001 node 115: VecDeque ring folds of L1Map copies

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** Two probe programs compiled with Rust 1.95.0 emit three functions. Each equals one or more complete
.eh_frame FDEs of node 115 that had no registered window. Together they cover four windows, 1,803 bytes. Every byte
outside the 12 relocation fields and the exception tables is equal, and the comparison resolves every operand. The
windows are registered in `research/byte-windows/dep-rust-core-l1map-ring-folds.json` (two in the first version of
this packet, two newly registered on 2026-12-23).

| Start | Bytes | Function | Row stand-in (key => value) |
| --- | ---: | --- | --- |
| `0x4fd1610` | 396 | `<Cloned<vec_deque::Iter<Row>>>::fold` into `VecDeque::write_iter` | `(Bytes<20>, u64) => Words<9>` (0x68 rows) |
| `0x4fd4370` | 491 | the same, other row | `(i32, u32, u32) => Words<8>` (0x50 rows) |
| `0x4fd08d0` | 458 | the same, other row | `Bytes<12> => Vec<E>` (0x28 rows; per-row call to `Vec<E>::clone` 0x5b43ab0, 0x148-byte E) |
| `0x4fd3220` | 458 | the same compiled body as `0x4fd08d0` | as above, but the node calls `0x5b45200`, a `Vec::clone` with 0x20-byte elements |

Their callers, `0x582e140`, `0x584eb40`, `0x584bc80` and `0x5850900`, are registered `VecDeque::clone` / L1Map row clones. The windows are tagged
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

## The Vec rows (2026-12-23)

`src/bin/l1map_copies_rings_vec.rs` builds the row `(Bytes<12>, Vec<E>)`. The node row copies a u64 and a u32 at
offsets 0 and 8 and passes `&row.1` (offset 0x10) to a `Vec::clone` that reads the length at +0x10 and the pointer
at +8. `E` is a 0x148-byte stand-in with a non-trivial `Clone`. The fold takes the node form only when `Vec<E>::clone`
is address-taken (here a `#[used]` static): otherwise LLVM promotes its arguments to (pointer, length) and the call
site differs. That observation comes from scratch probes that are not kept in the packet; only the committed probe and
its logged outputs are evidence.

`0x4fd3220` equals the same compiled body outside relocation fields, but its call goes to `0x5b45200`
(a `Vec::clone` of 0x20-byte elements), not to `0x5b43ab0`. Its row therefore has another `Vec` element type; the
window reuses one compiled body for a copy with a different callee and its call field was resolved from the node.

At 16 codegen units (negative control in `offline.log`) none of the four folds is emitted in the node form. The same
16-unit build instead emits `BTreeMap<Bytes<12>, Vec<E>>::clone_subtree` equal to the free FDE `0x520f600`
(1,159 bytes); that window is not part of this packet.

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
