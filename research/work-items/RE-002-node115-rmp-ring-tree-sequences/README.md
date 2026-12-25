# RE-002 #11389 #3929: rmp-serde sequence writers over ring-or-tree maps, second band

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d2ab6ae85b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 10 complete functions of the node (13,920 bytes, 13,136 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2229530` | 1,467 | deque | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::DequeIter<rm` |
| `0x22622c0` | 1,467 | deque | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::DequeIter<rm` |
| `0x4136270` | 1,435 | votes | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<(),` |
| `0x4138750` | 1,248 | ring | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<rmp` |
| `0x414b670` | 1,412 | votes | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<rmp` |
| `0x4156260` | 1,419 | votes | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<(),` |
| `0x417ca30` | 1,467 | ring | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<rmp` |
| `0x418b000` | 1,467 | ring | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<rmp` |
| `0x418e8c0` | 1,419 | votes | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<(),` |
| `0x4197630` | 1,119 | ring | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<rmp_ring_tree::RingIter<rmp` |

Builds: `deque` is `harness/Cargo.toml`, target `deque`, 16 units; `ring` is `harness/Cargo.toml`, target `ring`, 16 units; `votes` is `harness/Cargo.toml`, target `votes`, 16 units.

All ten functions are `<&mut rmp_serde::Serializer<W, C>>::collect_seq` over an ordered map that is a ring of pairs while it is small and a
tree when it is large. `harness/src/lib.rs` has two forms of the iterator over that map: `DequeIter` holds a `vec_deque::Iter`, `RingIter` holds
the two slices of the ring. Each binary writes a list of maps with `rmp_serde::to_vec` and `to_vec_named`, once inside a struct with a flattened
field and once more as a second field, so that the pair writer for the buffered output is a shared function.

What the node code shows (offsets are inside one ring element):

| Node function | Element | Key | Value |
| --- | ---: | --- | --- |
| `0x2229530`, `0x418b000` | 0x30 | 20 bytes at 0, passed by reference | at 0x18, through `serialize_newtype_struct` with the 21-byte name `UnvalidatedCollection`; the payload is a tree of 32-bit numbers |
| `0x22622c0`, `0x417ca30` | 0x28 | a word at 0, passed by value | at 8, through `serialize_newtype_struct` with the 7-byte name `SideMap` |
| `0x4138750` | 0x28 | a string at 0 | at 0x18, an optional 64-bit number |
| `0x4197630` | 0x20 | a string at 0 | at 0x18, one byte written as `normal`, `noCross` or `strictIsolated` |
| `0x4136270` | 0x28 | zero-sized | vote-tracker value of 0x28 bytes |
| `0x4156260`, `0x418e8c0` | 0x40 | zero-sized | vote-tracker value of 0x40 bytes |
| `0x414b670` | 0x60 | 32 bytes at 0, written as hex text | vote-tracker value of 0x40 bytes at 0x20 |

The functions near `0x22xxxxx` test the iterator tag with `cmp qword ptr [rdx], 2`, those near `0x41xxxxx` with `cmp dword ptr [rdx], 2`. The two
iterator forms reproduce the two tests at the 16 units of the profile. That is a property of this harness: with the first form and 3 units the
`dword` test appears as well, so the difference does not prove two iterator types in the node.

Build devices: a second newtype over each payload (`UnvalidatedVec`, `SidesOnly`) keeps `serialize_newtype_struct` a call; the set of 32-bit numbers
occurs only inside the newtypes, so that its writer is inlined there; the other maps in the lists keep the element writers shared.
The vote-tracker values follow the layout in RE-008-node115-consensus-identity-batch-31 and RE-002-node115-p19-l1map-rmp-encoders, which matched the
`qword` copies of `0x4136270`, `0x4156260` and `0x414b670`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 54 referenced symbols: 30 different body; 21 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d517e0` | rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter> (RE-002-node115-thinlto-std-vendor-census-units) | different body: 1966 bytes built, 626 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d517e0` | rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter> (RE-002-node115-thinlto-std-vendor-census-units) | different body: 1966 bytes built, 626 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e9c70` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17hcdaeb6ecca4a11c8E (RE-002-node115-rmp-encode-link) | different body: 1966 bytes built, 658 in the node |
| `<rmp_ring_tree::ring_votes::UniqueKeyState<(), rmp_ring_tree::Y32, rmp_ring_tree::Y20> as ` | `0x367d890` | same compiled body as node115-i3917-bridge-vote-key-state-ser-367ee80, but 1 of  (RE-001-node115-exact-copy-registration) | different body: 739 bytes built, 630 in the node |
| `<rmp_ring_tree::ring_votes::ValueState<rmp_ring_tree::Y20, rmp_ring_tree::Z20> as serde_co` | `0x367bcf0` | ValueState<B32,B12,()>::serialize (BufWriter, copy 2) (RE-008-node115-consensus-identity-batch-31) | different body: 697 bytes built, 666 in the node |
| `<rmp_ring_tree::ring_votes::ValueState<rmp_ring_tree::Y20, rmp_ring_tree::Z20> as serde_co` | `0x367c2f0` | ValueState<B20,B20,()>::serialize (BufWriter, copy 2) (RE-008-node115-consensus-identity-batch-31) | different body: 697 bytes built, 671 in the node |
| `<(&rmp_ring_tree::Id, &rmp_ring_tree::Sides<rmp_ring_tree::Volume>) as serde_core::ser::Se` | `0x41bf8e0` | serde_core 1.0.229 generic over stand-in types: serde_core::ser::impls::<impl se (RE-002-node115-p19-l1map-rmp-encoders) | different body: 591 bytes built, 603 in the node |
| `<(&rmp_ring_tree::Id, &rmp_ring_tree::Sides<rmp_ring_tree::Volume>) as serde_core::ser::Se` | `0x2289b50` | serde_core 1.0.229 generic over stand-in types: serde_core::ser::impls::<impl se (RE-002-node115-p19-l1map-rmp-encoders) | different body: 591 bytes built, 603 in the node |
| `<(&rmp_ring_tree::Text, &core::option::Option<u64>) as serde_core::ser::Serialize>::serial` | `0x41bab50` | serde_core 1.0.229 _ZN10serde_core3ser5impls72_$LT$impl$u20$serde_core..ser..Ser (RE-002-node115-vendored-p20-rmp-containers) | different body: 640 bytes built, 654 in the node |
| `<(&rmp_ring_tree::User, &rmp_ring_tree::Unvalidated<alloc::collections::btree::set::BTreeS` | `0x41bc600` | serde_core::ser::impls::<impl serde_core::ser::Serialize for (T0, T1)>::serializ (RE-002-node115-harness-rematch-map-writers) | different body: 591 bytes built, 603 in the node |
| `<(&rmp_ring_tree::User, &rmp_ring_tree::Unvalidated<alloc::collections::btree::set::BTreeS` | `0x2289db0` | serde_core::ser::impls::<impl serde_core::ser::Serialize for (T0, T1)>::serializ (RE-002-node115-harness-rematch-map-writers) | different body: 591 bytes built, 603 in the node |
| `<(&(), &rmp_ring_tree::ring_votes::ValueState<rmp_ring_tree::Y20, rmp_ring_tree::Z20>) as ` | `0x41b99a0` | vendored-crates generic, type arguments not established (_ZN10serde_core3ser5imp (RE-002-node115-trading-state-encoders) | different body: 573 bytes built, 585 in the node |
| `<(&(), &rmp_ring_tree::ring_votes::ValueState<rmp_ring_tree::Y20, rmp_ring_tree::Z20>) as ` | `0x41c4970` | vendored-crates generic, type arguments not established (_ZN10serde_core3ser5imp (RE-002-node115-trading-state-encoders) | different body: 573 bytes built, 585 in the node |
| `<(&(), &rmp_ring_tree::ring_votes::UniqueKeyState<(), rmp_ring_tree::Y32, rmp_ring_tree::Y` | `0x41bdc40` | vendored-crates generic, type arguments not established (_ZN10serde_core3ser5imp (RE-002-node115-trading-state-encoders) | different body: 573 bytes built, 585 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x41cf6c0` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 405 bytes built, 357 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x2297f40` | action-wire multisig user address element [FDE twin of; relocation destinations  (RE-001-node115-foundation-fde-twins) | different body: 405 bytes built, 357 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x41a3420` | rmp-serde generic instantiated for the Action / VoteGlobalAction MessagePack wri (RE-002-i3929-rmp-l1map-action-seq) | different body: 1124 bytes built, 658 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x226d220` | rmp-serde generic instantiated for the Action / VoteGlobalAction MessagePack wri (RE-002-i3929-rmp-l1map-action-seq) | different body: 1124 bytes built, 658 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x41d3f60` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 504 bytes built, 489 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x41d3f60` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 504 bytes built, 489 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x22997f0` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 504 bytes built, 489 in the node |
| `<alloc::collections::btree::map::Iter<rmp_ring_tree::Id, rmp_ring_tree::Sides<rmp_ring_tre` | `0x37c9030` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 516 bytes built, 548 in the node |
| `<alloc::collections::btree::map::Iter<rmp_ring_tree::Id, rmp_ring_tree::Sides<rmp_ring_tre` | `0x2388380` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 516 bytes built, 548 in the node |
| `<alloc::collections::btree::map::Iter<rmp_ring_tree::Hash, rmp_ring_tree::ring_votes::Valu` | `0x37c8780` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 522 bytes built, 554 in the node |
| `<alloc::collections::btree::map::Iter<rmp_ring_tree::Text, core::option::Option<u64>> as c` | `0x37cd530` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<rmp_ring_tree::Text, rmp_ring_tree::MarginMode> as c` | `0x37c50e0` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 503 bytes built, 535 in the node |
| `<alloc::collections::btree::map::Iter<rmp_ring_tree::User, rmp_ring_tree::Unvalidated<allo` | `0x37c3960` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 506 bytes built, 538 in the node |
| `<alloc::collections::btree::map::Iter<rmp_ring_tree::User, rmp_ring_tree::Unvalidated<allo` | `0x23876e0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 506 bytes built, 538 in the node |
| `<alloc::collections::btree::map::Iter<(), rmp_ring_tree::ring_votes::ValueState<rmp_ring_t` | `0x37c7030` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 513 bytes built, 545 in the node |
| `<alloc::collections::btree::map::Iter<(), rmp_ring_tree::ring_votes::UniqueKeyState<(), rm` | `0x37cc960` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 501 bytes built, 533 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/encode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rmp-ring-tree-sequences/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rmp-ring-tree-sequences/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
