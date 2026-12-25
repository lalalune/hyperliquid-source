# RE-001 rust-core p06 · The Action destructor at 0x38f74f0 with three coin-map destructors out of line

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Question: [RE-005-i3912-action-drop-units-3](../RE-005-i3912-action-drop-units-3/README.md) left 0x38f74f0 (4,108 bytes) open as a sibling of
0x51c1f00. What separates it?

## Result

| FDE extent | Type | Bytes | Units | Raw equal | Fixed bytes |
|---|---|---:|---:|---:|---:|
| 0x38f74f0..0x38f84fc | Action | 4,108 | 6 | 3,682 | 3,640/3,640 |

Every byte outside a relocation field is equal, and so are CIE, CFI, exception table (204 bytes) and the three jump tables (118, 11 and 28 rows).
The type definitions are those of `src/node115-alt-trading-action-deserialize` with the layout stand-ins of the earlier packets
(`build.sh`; two of the earlier `deploy.rs` stand-ins are part of the source by now and are no longer applied).
The window is registered under `action-wire` (the owner of the Action type), not under rust-core.

## What selects this variant (observations on the rebuild)

Compared with the `retain.rs` of units-3:

- The node tail-calls three `BTreeMap` destructors keyed by coin (`jmp 0x39354e0`, `0x39336f0`, `0x3930340`), each with the drop of the owned
  iterator expanded inside. The rebuild gives that shape when each of these map types has a second user of `BTreeMap::drop` (`users::dispose`)
  and no user that consumes it by value (the `users::rows` users of units-3 for the coin maps are gone). The value types are
  `Unvalidated<MarginTableId>`, `MarginMode` and `Option<u64>`.
- There is no outside user of `btree_set::IntoIter<Asset>::next` (control `control-set-iter`: 4,026 bytes).
- The destructor of `RegisterAssetRequest` has no other user (control `control-r`: 4,041 bytes); that of `Option<DecimalString>` has one.

As in the earlier packets, the build shows that such users are sufficient; which node functions they are is unknown. The weights and the unit
count are build devices.

## Limits

- Callees are recorded, not claimed. offline.log lists the eleven calls whose target differs from the callee of the same build: map destructors
  and iterator steps with stand-in key or value types (14 to 770 fixed bytes apart, or another length) and a `VoteGlobalAction` destructor
  (763 bytes against 772).
- A destructor shows layout, not names. The names come from `src/node115-alt-trading-action-deserialize`.
- Final placement and whole-ELF identity are open. No gate changes.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, from the repository root with fresh directories under work/.
Nothing is executed except the compiler; `true` stands in for the linker.

```sh
p=research/work-items/RE-001-node115-rust-core-p06-action-drop-coin-maps
bash research/work-items/RE-005-i3912-action-u8/build.sh work/act0 work/actdeps
bash $p/run.sh work/cm- work/actdeps; python3 -B $p/check.py --build work/cm-
python3 -B $p/check.py | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```
