# RE-001 node 115: destructors of a row vector followed by an L1Map

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe program compiled with Rust 1.95.0 emits two destructors. They equal 5 complete .eh_frame FDEs of
node 115 that had no registered window, 660 bytes each, 3,300 bytes in all. Every byte outside the 70 relocation
fields and every exception table is equal, and the comparison resolves every operand. The five windows are newly
registered in `research/byte-windows/dep-rust-core-l1map-row-drops.json`.

| Function | Windows | Row size |
| --- | --- | ---: |
| `drop_in_place::<RowsAndMap288>` | `0x51b2f70`, `0x5625690`, `0x59487f0` | 0x288 |
| `drop_in_place::<RowsAndMap278>` | `0x5622a70`, `0x5946950` | 0x278 |

Both types are `(Vec<Row>, L1Map<Bytes<20>, Vec<u64>>)` in memory order (the vector at 0, the map at 0x18). Each row
is dropped by a separate call that can unwind. On unwinding, the map is dropped by the registered
`L1Map<Bytes<20>, Vec<u64>>` destructor `0x51b3740` of the alt-l1map-ops packet.

## Owner

Among the callers are the registered order-book windows `0x54c8bf0` and `0x54c9200` (`system_spot_order`). The windows are
tagged `component: orderbook`, `dependency: rust-core`. The code is core drop glue for a first-party type of unknown name.

## Probe history

- The first build had a row destructor that cannot unwind and no other users of the map. It gave a 1,263-byte body,
  with the tree iterator `dying_next` inlined and no landing pad. That build was the same at one codegen unit.
- The final program changes both: the row destructor can unwind, and the crate uses the same map elsewhere (the
  `operations!` macro of the alt-l1map-ops packet for `Bytes<20> => Vec<u64>`). We did not test the two changes one at
  a time.
The first build was exploratory and is described here only as an observation. The packet keeps only the final program, and its output is in `offline.log`.

## Method

`rebuild.py` imports `RE-001-node115-alt-l1map-ops/rebuild.py` and, through it, the comparison of the rows packet. It
changes the probe directory to this packet and leaves out the FDEs that the ops packet records. The probe uses
`l1_map.rs` of the insert packet and `layouts.rs` of the ops packet unchanged. `register.py` writes the shard and
pins the digests.

## Unknowns

- The row types are opaque stand-ins of the right size. A match fixes the size of a row, that its destructor is a
  separate call, and the layout of the map. It does not fix what the rows contain or what the type is called.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-p08-l1map-drops/rebuild.py --build /tmp/row-drops --write --discover
python3 -B research/work-items/RE-001-node115-p08-l1map-drops/rebuild.py
python3 -B research/work-items/RE-001-node115-p08-l1map-drops/register.py
python3 -B -m unittest tests.test_p08_l1map_row_drops_115
```
