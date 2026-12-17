# RE-011 node 115: Reth115 block wrapper JSON serializer 0x22eb100 (relocation-qualified match)

Target: node 115 (sha256 a6e2897c...5301), complete .eh_frame FDE 0x22eb100..0x22eb581 (1153 B), two direct
callers (0x25b4652, 0x29a645c). The function writes `{"Reth115": {"header": ..., "body": ...}}` with the serde_json
PrettyFormatter after cloning the value and converting it through a cross-crate `From` call.

## Observations (from `offline.log`)
- `verify.py --rebuild`: the linked harness body is 1153 B and has 0 shape-diff lines against the target
  (calls, jumps and rip-relative operands masked); the rebuilt body equals `built-reth115.bin`.
- `qualify.py --rebuild`: the post-ThinLTO object body (`object-reth115.bin`) equals the complete target FDE
  outside 33 relocation fields (132 masked bytes): 1042 raw-equal bytes, 0 unequal non-relocation bytes.
  Every exact relocation symbol decodes to one target destination, distinct symbols to distinct destinations.
  The 6 referenced data literals equal the target bytes: the keys `Reth115`, `header`, `body`, the
  `unreachable!()` message, and two serde_json ser.rs panic Locations.
- Destinations: Block clone 0x2384b20 (direct call), `From<Reth115Block> for EvmBlock` through GOT slot
  0x64e22d0 (RELATIVE to 0x176b890), SealedHeader serializer 0x2336090, BlockBody serializer 0x23322f0,
  drop_in_place<BlockBody> 0x23092e0, drop_in_place<EvmBlock> 0x2309250 (cleanup), serialize_key
  0x26077c0, format_escaped_str_contents 0x25bf330, end_object 0x232b070, do_reserve_and_handle 0x231e050.
- Negative controls, same log: `qualify.py --no-remap` leaves 2 of 6 literals unequal (Location file path);
  `--cgu 16` gives 1482 B and 430 diff lines; `--cgu 1` inlines the function into its caller;
  `--control no-repr-c` (SealedBlock fields left to rustc layout) gives 62 diff lines;
  `--control inline-from` (`From` inlined, `seal_slow` as the out-of-line callee) gives 70 diff lines.

## Inferences
- Source shape: a first-party wrapper with `#[derive(Clone, Serialize)] #[serde(into = "EvmBlock")]` and
  `enum EvmBlock { Reth115(SealedBlock) }`. The derived `into` path clones the block, calls a non-generic
  `From` defined in another crate (hence the GOT call), and inlines `serialize_newtype_variant` plus the
  derived `SealedBlock { header, body }` serializer. The `From` body is the out-of-line function, not an
  inlined `seal_slow` (inline-from control).
- The block clone stays out of line only with a second user of `Block::clone` (`dup_block`), the same
  last-call-bonus effect as the end_object case in RE-011-node115-evm-json-pretty-22eab20.
- The CGU context (cgu=2, the L1ToEvm types and filler structs) is reused from that packet; the serde_json
  Location needs `--remap-path-prefix` to `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json`.

## Unknowns and limits
- `harness/rethp` is a layout stand-in for the unvendored reth/alloy types (Bytes, Header, SealedHeader,
  BlockBody, Block), not their source. It fixes only the sizes and offsets this function sees: Bytes
  (vtable first) at +0x40, SealedHeader 0x320 B, body at +0x320, Block 0x378 B. SealedBlock is pinned with
  `#[repr(C)]`; the real crate reaches the same order through its own field types.
- Only 0x22eb100 is claimed. The callees (0x2384b20, 0x176b890, 0x2336090, 0x23322f0, drop glue) are not
  claimed; their stand-in bodies differ from the target. The `harness/hlevm` names (`Reth115Block`,
  `EvmBlock`) are model names; only the `Reth115`, `header` and `body` keys are proven.

## Reproduce (offline, vendored crates, cargo +1.95.0)

```
python3 -B research/work-items/RE-011-node115-evm-reth115-json-22eb100/verify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-reth115-json-22eb100/qualify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-reth115-json-22eb100/qualify.py --no-remap
python3 -B research/work-items/RE-011-node115-evm-reth115-json-22eb100/verify.py --control no-repr-c
python3 -B research/work-items/RE-011-node115-evm-reth115-json-22eb100/verify.py --control inline-from
python3 -m unittest tests.test_evm_reth115_json_22eb100_115
```
