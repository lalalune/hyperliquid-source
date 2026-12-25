# RE-001 node 115: clone of a 0x48-byte value with an L1Map and a BTreeMap behind newtypes

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the probe is compiled, never run, and
the node is read as bytes.

**Result.** One probe program compiled with Rust 1.95.0 (ThinLTO, overflow checks, 16 codegen units) emits two
functions that equal two complete .eh_frame FDEs of node 115 that had no registered window: 790 bytes. Every byte
outside the 22 relocation fields is equal, the exception tables are equal, and the comparison resolves every operand.
The windows are registered in `research/byte-windows/rust-alloc-p08-l1map-wrapped-maps-clone.json`, tagged
`component: foundation`, `dependency: rust-alloc` (the owner table gives both as led by `sysroot:alloc`). Not
first-party credit. The raw output is in `offline.log`.

| Start | Bytes | Function | Calls |
| --- | ---: | --- | --- |
| `0x5208e20` | 332 | derived `Clone::clone` of the value, with `BTreeMap::clone` and `L1Map::clone` inlined | `clone_subtree` `0x522f620` (the L1Map tree), `VecDeque::clone` `0x5854330`, `clone_subtree` `0x521b4d0` (the second map), drop `0x51af200` on unwind |
| `0x561a000` | 458 | `<&mut F as FnMut>::call_mut`, the `map_fold` closure that clones `(u64, value)` rows of a BTreeMap iteration into a Vec | the same three clones, then `0x5628f00` |

The part list labelled `0x5208e20` as next to a `TokenChange` clone; it is not one. Its callers are `0x52225d3` and
`0x52227bb` in the registered `clone_subtree` `0x52224e0` (RE-001-node115-alt-l1map-wrapped-copies), so the value
is the value type of that BTreeMap. `0x561a000` was parked in run 12 of the p08 notes at a 0.64 ratio.

## Observations (node bytes)

- Value layout: 16 bytes at 0 copied as one `movups` load that is made before the map clones, an L1Map at 0x10
  (`VecDeque` when the word at 0x10 is not 0x8000000000000000, else a `BTreeMap` with root 0x18, height 0x20,
  length 0x28) and a `BTreeMap` at 0x30 (root 0x30, height 0x38, length 0x40).
- The L1Map clone result is built in a temporary and then moved; the final stores write the BTreeMap at 0x30 first,
  then the copied bytes and the L1Map.
- The two `clone_subtree` callees differ, so the two maps have different key or value types.

## What fixes the body (inferences tested by builds)

- `Value48((u64, u64), WrappedMap(L1Map<u64, u64>), WrappedTree(BTreeMap<u64, Bytes<12>>))`, `repr(C)`. The types
  are layout stand-ins; `repr(C)` holds the node's offsets.
- Both newtypes are needed. `controls.py` rebuilds the probe without them: a plain L1Map gives a 319-byte function
  (the clone result is not moved through a temporary), a plain BTreeMap gives 332 bytes with 50 differing bytes
  (the store order), both plain give 319 bytes. A `Copy` 16-byte field such as `Words<2>` or `Bytes<16>` gave 323
  bytes in scratch builds (the load sinks after the calls); `(u64, u64)` keeps it early. These scratch builds are not
  kept.
- With one value type for both maps, the comparison rejects both functions: one `clone_subtree` symbol would be sent
  to two node functions. `Bytes<12>` for the second map is a stand-in for that difference.

## Unknowns

- The real value type and its owner crate. The L1Map is the node's `base` map; the field names and the key and value
  types of both maps are not recovered.

## Files

- `src/bin/l1map_copies_wrapped_maps.rs`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`: the probe (MIT). It uses
  the `copies!` callers of RE-001-node115-alt-l1map-ops and the L1Map of RE-001-node115-alt-l1map-insert.
- `rebuild.py`: build, object scan and comparison, imported from RE-001-node115-alt-l1map-ops; without `--build` it
  compares the stored bodies with the node again.
- `controls.py`: the probe without its newtypes.
- `register.py`: writes or checks the registry shard and the evidence digests.
- `records.json`, `bodies.bin`: comparison records and compiled bodies. `offline.log`: commands and output.
  `MANIFEST.sha256`: digests.

Test: `python3 tools/run_tests.py --only tests/test_p08_l1map_wrapped_maps_clone_115.py`.
