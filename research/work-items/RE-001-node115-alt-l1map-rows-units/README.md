# RE-001 #11390 #3929: functions of node #115 from the alt-l1map-rows harness at other codegen-unit counts

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7397c0933c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 12 complete functions of the node (11,038 bytes, 10,405 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x235e650` | 801 | l1map-rows-probe-u8 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, alloc::vec::Vec<u64>)> as alloc::vec::spec_from_iter::Spec` |
| `0x2368fe0` | 769 | l1map-rows-probe-u8 | `<alloc::vec::Vec<(u8, alloc::vec::Vec<u64>)> as alloc::vec::spec_from_iter::SpecFromIter<(u8, alloc::vec:` |
| `0x23802c0` | 797 | l1map-rows-probe-u8 | `<alloc::vec::Vec<(alloc::string::String, l1map_rows_probe::Bytes<20>)> as alloc::vec::spec_from_iter::Spe` |
| `0x2381be0` | 781 | l1map-rows-probe-u8 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, alloc::vec::Vec<u8>)> as alloc::vec::spec_from_iter::SpecF` |
| `0x3da9240` | 981 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<u64, l1map_rows_probe::l1_` |
| `0x3da9d30` | 981 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<u64, l1map_rows_probe::l1_` |
| `0x3db1e90` | 955 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(u64, (l1map_rows_probe::l1_map::L1Map<u64, u64>, u64))> as alloc::vec::spec_from_iter::` |
| `0x3dbc550` | 981 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<u64, l1map_rows_probe::l1_` |
| `0x3dbfc10` | 981 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<u64, l1map_rows_probe::l1_` |
| `0x3dc40b0` | 1,028 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<16>, (l1map_rows_probe::l1_map::L1Map<u64, u64>, l1map_rows_pro` |
| `0x3dcb490` | 955 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(u64, (l1map_rows_probe::l1_map::L1Map<u64, u64>, u64))> as alloc::vec::spec_from_iter::` |
| `0x3dd3b20` | 1,028 | l1map-rows-probe-u4 | `<alloc::vec::Vec<(l1map_rows_probe::Bytes<16>, (l1map_rows_probe::l1_map::L1Map<u64, u64>, l1map_rows_pro` |

Builds: `l1map-rows-probe-u4` is [RE-001-node115-alt-l1map-rows](../RE-001-node115-alt-l1map-rows/) `Cargo.toml`, target `l1map-rows-probe`, 4 units; `l1map-rows-probe-u8` is [RE-001-node115-alt-l1map-rows](../RE-001-node115-alt-l1map-rows/) `Cargo.toml`, target `l1map-rows-probe`, 8 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 42 referenced symbols: 21 equal body; 17 different body; 2 not compiled by this harness; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(l1map_rows_probe::Bytes<16>, (l1map_rows_probe` | `0x3d85870` | core (rustc-1.95.0-sysroot) _ZN4core3ptr82drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 92 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(l1map_rows_probe::Bytes<16>, (l1map_rows_probe` | `0x3d8b970` | core (rustc-1.95.0-sysroot) _ZN4core3ptr82drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 92 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe:` | `0x3d82a50` | core (rustc-1.95.0-sysroot) _ZN4core3ptr83drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 92 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe:` | `0x3d86cf0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr83drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-wave20-vec-cleanup-link) | different body: 92 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe:` | `0x3d894e0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr83drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 92 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, l1map_rows_probe:` | `0x3d8b150` | core (rustc-1.95.0-sysroot) _ZN4core3ptr83drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 92 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(u64, (l1map_rows_probe::l1_map::L1Map<u64, u64` | `0x3d8b360` | core (rustc-1.95.0-sysroot) _ZN4core3ptr111drop_in_place$LT$alloc..collections.. (RE-002-node115-hashbrown-wave20-glue-link) | different body: 100 bytes built, 94 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(u64, (l1map_rows_probe::l1_map::L1Map<u64, u64` | `0x3d8bf70` | core (rustc-1.95.0-sysroot) _ZN4core3ptr111drop_in_place$LT$alloc..collections.. (RE-002-node115-hashbrown-wave20-glue-link) | different body: 100 bytes built, 94 in the node |
| `core::ptr::drop_in_place::<alloc::collections::vec_deque::into_iter::IntoIter<(u64, (l1map` | `0x3d8ccc0` | core (rustc-1.95.0-sysroot) drop_in_place for a probe row layout [stand-in types (RE-001-node115-alt-l1map-rows) | different body: 208 bytes built, 215 in the node |
| `core::ptr::drop_in_place::<[(l1map_rows_probe::Bytes<16>, (l1map_rows_probe::l1_map::L1Map` | `0x452cc40` | core (rustc 1.95.0) core::ptr::drop_in_place<[(User,ValidatorState)]> [layout-eq (RE-001-node115-foundation-p07-cgu4-slice-drops) | same length, 44 fixed bytes differ |
| `core::ptr::drop_in_place::<[(l1map_rows_probe::Bytes<16>, (l1map_rows_probe::l1_map::L1Map` | `0x4531900` | core::ptr::drop_in_place::<[(alt_state_decode::Address, alt_state_decode::Unique (RE-008-alt-vote-trackers) | different body: 308 bytes built, 180 in the node |
| `core::ptr::drop_in_place::<[(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<` | `0x452d8d0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | different body: 324 bytes built, 308 in the node |
| `core::ptr::drop_in_place::<[(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<` | `0x452f350` | core (rustc 1.95.0) core::ptr::drop_in_place<[(User,L1Map<User,UserDelegation>)] (RE-001-node115-foundation-p07-cgu4-slice-drops) | different body: 324 bytes built, 308 in the node |
| `core::ptr::drop_in_place::<[(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<` | `0x4530ce0` | exact copy of node115-storage-archive-cleanup-24af750; every callee and data ref (RE-001-node115-exact-copy-registration) | different body: 324 bytes built, 388 in the node |
| `core::ptr::drop_in_place::<[(l1map_rows_probe::Bytes<20>, l1map_rows_probe::l1_map::L1Map<` | `0x4536920` | core::ptr::drop_in_place::<[(alt_state_decode::BridgeEpoch, alt_state_decode::st (RE-008-alt-vote-trackers) | different body: 324 bytes built, 308 in the node |
| `core::ptr::drop_in_place::<[(u64, (l1map_rows_probe::l1_map::L1Map<u64, u64>, u64))]>` | `0x4530fe0` | same compiled body as node115-i3917-bridge-w7-4532250, but 3 of 7 callee/data re (RE-001-node115-exact-copy-registration) | different body: 308 bytes built, 276 in the node |
| `core::ptr::drop_in_place::<[(u64, (l1map_rows_probe::l1_map::L1Map<u64, u64>, u64))]>` | `0x4532250` | bridge node115-i3917-bridge-w7-4532250 (RE-011-i3917-bridge-fde-wave7) | different body: 308 bytes built, 276 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 117 bytes built, 142 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-alt-l1map-rows/Cargo.toml
python3 -B research/work-items/RE-001-node115-alt-l1map-rows-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
