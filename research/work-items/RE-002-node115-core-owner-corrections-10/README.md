# RE-002-node115-core-owner-corrections-10

Owner and label corrections for six already-registered node #115 windows (708 B). No new windows, no new
matches, no change to any compared byte; only `dependency and `label fields change. Part of #11390.

## Observations (from each window's own evidence, see `offline.log`)

| Window | Bytes | Compiled symbol (own packet) | Was | Now |
| --- | ---: | --- | --- | --- |
| `0x3d54b40` | 82 | `core::ptr::drop_in_place<alloc::vec::in_place_drop::InPlaceDrop<EvmCheckpointEntry>>` | rust-alloc | rust-core |
| `0x247a840` | 176 | `core::ptr::drop_in_place<BTreeMap<u64, exch::E104>>` | rust-alloc | rust-core |
| `0x1c5cfb0` | 83 | `core::ptr::drop_in_place<DedupSortedIter<(), ...>>` (v0 symbol) | rust-alloc | rust-core |
| `0x475cb90` | 90 | `core::ptr::drop_in_place<DedupSortedIter<IpAddr, Arc<Semaphore>, ...>>` | rust-alloc | rust-core |
| `0x1768aa0` | 190 | `core::ptr::drop_in_place<InPlaceDstDataSrcBufDrop<Envelope, SignedWire>>` | rust-alloc | rust-core |
| `0x48587f0` | 87 | `core::ptr::drop_in_place<Result<(u64, Vec<u64>), rmp_serde::decode::Error>>` | rust-alloc, label `VecDeque::shrink_to::Guard::drop` | vendored-crates, label `rmp_serde Result drop_in_place (0x48587f0)` |

The symbol is read from the record that each registry row's `relocations pointer names.

## Rule applied

`core::ptr::drop_in_place` glue is rust-core whatever its alloc/core type parameters (corrections 4 to 9). Glue whose
payload is a third-party type (here `rmp_serde::decode::Error`) is tagged with that crate, `vendored-crates`, as the
packet's own writer intended.

## Writer fixes

- `RE-001-foundation-global-vote-iterator/census.py` and `register.py` now emit and assert rust-core, with a drop-glue label.
- `RE-001-node115-foundation-smallmap-content-wave5/rebuild.py` `classify tested `"alloc.."` before `rmp_serde`, so
  the rmp Result drop (its symbol mentions `alloc..vec..Vec`) took the VecDeque label and rust-alloc. The rmp test now
  comes first; its `records.json` row and the README count line are updated to match.
- RE-009 abci-evm-filter-identity, RE-010 begin-block-map104, RE-011 evm-signed-list and RE-012 i3911-a-promotion hold
  no dependency literal in code; only the registry row changes (label now says drop glue). The map104 README now
  names rust-core.
- MANIFESTs of the three edited packets are rebound, and the shard pin in the RE-012-i3911-a-promotion MANIFEST; the records.json pin in `research/byte-windows.json` is updated.

Not changed: `0x282b1d0` is `<vec::IntoIter as Drop>::drop` itself (an alloc impl), so it stays rust-alloc.

## Reproduce

    python3 research/work-items/RE-002-node115-core-owner-corrections-10/check.py

The check reruns the two writers that set these tags in code and compares them with the registry.
