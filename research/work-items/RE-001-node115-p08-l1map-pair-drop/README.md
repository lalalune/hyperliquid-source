# RE-001 node 115: destructor of an L1Map row that holds two L1Maps

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe program compiled with Rust 1.95.0 at one codegen unit emits a destructor that equals the
complete .eh_frame FDE `0x5946e00` (362 bytes) of node 115. Before this packet, that FDE had no registered window. Every
byte outside the 7 relocation fields and the exception table are equal, and the comparison resolves every operand.
The window is newly registered in `research/byte-windows/dep-rust-core-l1map-pair-drop.json`.

The type is `(u64, L1Map<K, V>, L1Map<K, V>)` in memory order. Each map has 0x60-byte rows that need no destructor.
The stand-in rows are `(u64, Words<11>)`. Changing the split to Bytes<20> and Words<9>, (i32, u32, u32) and Words<10>,
Bytes<32> and Words<8>, or (u64, u64) and Words<10> gave the same body as these rows in exploratory builds at 16 units. So we take the match to fix only the
row size. On unwinding, the second map is dropped by the registered `0x5948450`. The registered caller
`0x59d3c70` is `Drop for vec::IntoIter` of L1Map rows. So this is the row of an L1Map whose value holds two maps. It is
tagged `component: foundation`, `dependency: rust-core`, like its registered sibling `0x594d6e0`.

## Codegen units

At 16 codegen units the same program gives a 362-byte body with the tree branch first. It does not match
(`offline.log`, negative control: 0 windows). At one unit the vector branch comes first, as in the node. The packet
RE-001-node115-p08-l1map-drops needs the default 16 units for its windows, so this window is in its own packet.

## Method

`rebuild.py` imports `RE-001-node115-alt-l1map-ops/rebuild.py` and, through it, the comparison of the rows packet. The
probe uses `l1_map.rs` of the insert packet and `layouts.rs` of the ops packet unchanged. Its `operations!` block
gives the crate other users of the same map. `register.py` writes the shard and pins the digests.

## Unknowns

- The key type, the row types and the name of the value type are not known. The sibling `0x59508a0` (on another
  part list) differs and is not matched here.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-p08-l1map-pair-drop/rebuild.py --build /tmp/pair-drop --write --discover
python3 -B research/work-items/RE-001-node115-p08-l1map-pair-drop/rebuild.py
python3 -B research/work-items/RE-001-node115-p08-l1map-pair-drop/register.py
python3 -B -m unittest tests.test_p08_l1map_pair_drop_115
```
