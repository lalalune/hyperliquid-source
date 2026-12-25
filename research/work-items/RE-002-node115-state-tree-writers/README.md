# RE-002 #11389 #3929: MessagePack and pretty JSON writers of the saved node #115 state, compiled from one state tree

- Component: exchange, foundation, orderbook; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `746988a647`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 21 complete functions of the node (42,509 bytes, 40,329 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x21fa4a0` | 1,532 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&indexmap::map::IndexMap<tr` |
| `0x21fb580` | 1,752 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x2203b00` | 2,413 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x2228e60` | 1,740 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x222d8b0` | 1,542 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&alloc::collections::btree:` |
| `0x222e780` | 2,316 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x22330d0` | 3,526 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x2269110` | 3,348 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x227d760` | 643 | u6 | `<rmp_serde::encode::MaybeUnknownLengthCompound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::DefaultConfig> as serde_core::ser::Serialize` |
| `0x3c2be20` | 1,220 | u6 | `<trading_state_encoders_one::exch::AbstractionCounters as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::` |
| `0x41320d0` | 1,740 | u9 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x413c060` | 1,752 | u9 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x4140b70` | 3,510 | u9 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x41567f0` | 2,413 | u9 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x41577f0` | 3,348 | u9 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x4175db0` | 1,532 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&indexmap::map::IndexMap<tr` |
| `0x4185b60` | 1,542 | u6 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&alloc::collections::btree:` |
| `0x4498c50` | 1,670 | u9 | `<trading_state_encoders_one::book::OrderDescription as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<` |
| `0x472f400` | 1,300 | u5 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeTupleVariant>::serialize_field::<t` |
| `0x5013e50` | 1,835 | u6 | `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::Serializer>::collect_seq::<trading_s` |
| `0x5064030` | 1,835 | u6 | `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::Serializer>::collect_seq::<trading_s` |

Builds: `u6` is `harness/Cargo.toml`, target `trading_state_encoders_one`, 6 units; `u9` is `harness/Cargo.toml`, target `trading_state_encoders_one`, 9 units; `u5` is `harness/Cargo.toml`, target `trading_state_encoders_one`, 5 units.

## What the harness models

`harness/l` declares the whole saved state as one tree of derived `Serialize` types: a one-field root, the exchange record with 59 fields,
its first field with 17 fields, and every part below them (`full.rs` holds the two records, the other modules the parts). `harness/fu` holds the
save routine: a path ending in `.rmp` goes through `rmp_serde::to_vec_named`, any other path through `serde_json::to_vec_pretty`. Apart from the two growth
helpers named below `main` only saves the root, so every writer below is reached the way serde reaches it.

One tree matters because of two properties of the compiler. The generic functions of `rmp_serde::encode` for one crate are all placed in the
same codegen unit, and LLVM decides there which of them to inline by the number of callers. A harness that lists only some of the maps gets
other bodies than one that has the whole state.

## What the functions do

| Node | Bytes | Writes |
|---|---|---|
| `0x21fa4a0`, `0x4175db0` | 1532 | index map: 20-byte key, perp user state (72- and 24-byte entry maps are compared with their defaults first) |
| `0x21fb580`, `0x413c060` | 1752 | ordered map: 20-byte key, inner ordered map (writer `0x2200890` / `0x4129070`) |
| `0x2228e60`, `0x41320d0` | 1740 | ordered map: 20-byte key, inner ordered map (writer `0x22577a0` / `0x417cff0`) |
| `0x2203b00`, `0x41567f0` | 2413 | ordered map: integer key, optional range record |
| `0x222d8b0`, `0x4185b60` | 1542 | ordered set of (one byte, word) pairs |
| `0x222e780` | 2316 | ordered map: integer key, list of floats |
| `0x22330d0`, `0x4140b70` | 3526, 3510 | ordered map: 20-byte key, ordered set of a one-byte enum |
| `0x2269110`, `0x41577f0` | 3348 | ordered map: 20-byte key, pair of a word and an enum |
| `0x227d760` | 643 | one element (integer, float) of a sequence of unknown length |
| `0x3c2be20` | 1220 | the counters record at key `ac`, second copy of `0x2418800` |
| `0x4498c50` | 1670 | order description, pretty JSON |
| `0x472f400` | 1300 | pretty JSON tuple variant field: gas auction change |
| `0x5013e50`, `0x5064030` | 1835 | pretty JSON sequence over an ordered map of price levels |

Addresses at `0x21f....`-`0x22b....` and at `0x411....`-`0x41e....` are two copies of the same writers. The first has `cmp qword` and the
second `cmp dword` for the tag of the ordered map. The first copy comes out at 6 units, the second at 9 units; `0x4175db0` and `0x4185b60` of
the second are equal at 6 units too, because no ordered map with such a tag is iterated there. A third copy at `0x527....`-`0x534....` writes the
pair header inline and is not reached by this harness at any count from 1 to 16.

## Build devices

- Unit counts 6, 9 and 5 for the harness crate. The node has 16 units for each of its crates; the count here only moves the partition.
- `#[inline(always)]` on `UnknownLengthCompound::from` in the vendored rmp-serde 1.3.0 (`encode.rs` line 481, the only changed line). In the
  node this constructor is inlined everywhere.
- `grow8` and `grow32`: two extra users of `Vec` growth, so that the growth path stays out of line.
- The second crate `fu` for the save routine.
- Stand-in types with `#[inline(never)]` writers for four large parts whose own writers are not modelled here: `Uint`, `SignedTx`, `EvmBlock`, `Action`.

## Observed and inferred

Observed: bytes, offsets, call targets, string constants, panic locations. Inferred: every type and field name in the harness. The names of the
type arguments of the library functions are examples that compile to the same bytes.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 110 referenced symbols: 67 equal body; 35 different body; 4 same length; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<trading_state_encoders_one::book::PositionMap>` | `0x4534d30` | core (rustc-1.95.0-sysroot) _ZN4core3ptr209drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-collections-peer-relocations) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<trading_state_encoders_one::book::DailyScaledVlms>` | `0x45345b0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr209drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-wave20-enum-link) | different body: 43 bytes built, 171 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x41c6110` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h20278b576b88f0fbE (RE-002-node115-rmp-encode-link) | different body: 1184 bytes built, 1270 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d517e0` | rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter> (RE-002-node115-thinlto-std-vendor-census-units) | different body: 658 bytes built, 626 in the node |
| `<trading_state_encoders_one::book::PerpUserState as serde_core::ser::Serialize>::serialize` | `0x274d690` | nothing | different body: 1794 bytes built, 1125 in the node |
| `<trading_state_encoders_one::book::PerpUserState as serde_core::ser::Serialize>::serialize` | `0x3be9f50` | nothing | different body: 1794 bytes built, 1366 in the node |
| `<trading_state_encoders_one::book::Level<trading_state_encoders_one::book::PerpMarket> as ` | `0x51905a0` | Serialize for Level (trading state) (RE-002-node115-trading-state-encoders) | different body: 866 bytes built, 1064 in the node |
| `<trading_state_encoders_one::book::Level<trading_state_encoders_one::book::PerpMarket> as ` | `0x5190f00` | Serialize for Level (trading state) (RE-002-node115-trading-state-encoders) | different body: 866 bytes built, 1064 in the node |
| `<trading_state_encoders_one::exch::BucketCounter as serde_core::ser::Serialize>::serialize` | `0x420c6c0` | Locus u BorrowedNewtype Serialize with borrowed MessagePack sink (RE-010-i3919-exchange-locus-sinks) | different body: 342 bytes built, 387 in the node |
| `<trading_state_encoders_one::votes::GasAuctionChangeParams as serde_core::ser::Serialize>:` | `0x46b10d0` | GasAuctionChangeParams pretty JSON Serialize (RE-005-node115-vote-msgpack-serializers) | different body: 925 bytes built, 1107 in the node |
| `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as serde_` | `0x22962a0` | action-wire multisig user address element [FDE twin of; relocation destinations  (RE-001-node115-foundation-fde-twins) | different body: 356 bytes built, 357 in the node |
| `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as serde_` | `0x41ce910` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 356 bytes built, 357 in the node |
| `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as serde_` | `0x2296020` | <rmp_serde::encode::Tuple<W, C> as serde_core::ser::SerializeTuple>::serialize_e (RE-002-node115-harness-rematch-02) | same length, 10 fixed bytes differ |
| `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as serde_` | `0x41ced00` | Direct serializer generic (vendored-crates, $serde_core..ser..SerializeTuple$GT$ (RE-010-i3912-direct-action-serializers) | same length, 10 fixed bytes differ |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x2297f40` | action-wire multisig user address element [FDE twin of; relocation destinations  (RE-001-node115-foundation-fde-twins) | different body: 356 bytes built, 357 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x41cf6c0` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 356 bytes built, 357 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x2293c30` | <rmp_serde::encode::Tuple<W, C> as serde_core::ser::SerializeTuple>::serialize_e (RE-002-node115-harness-rematch-02) | same length, 10 fixed bytes differ |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x41ce7d0` | Direct serializer generic (vendored-crates, $serde_core..ser..SerializeTuple$GT$ (RE-010-i3912-direct-action-serializers) | same length, 10 fixed bytes differ |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x51325f0` | serde_json _ZN24node115_json_value_bytes9write_i6417h34ca14f522e1a233E (RE-002-node115-json-vec-integers-link) | different body: 434 bytes built, 474 in the node |
| `<trading_state_encoders_one::l1_map::L1Map<trading_state_encoders_one::exch::Date, trading` | `0x2e3aa40` | foundation L1Map<24B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1865 bytes built, 407 in the node |
| `<trading_state_encoders_one::l1_map::L1Map<trading_state_encoders_one::exch::Date, trading` | `0x3d22800` | foundation L1Map<24B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1865 bytes built, 407 in the node |
| `<trading_state_encoders_one::l1_map::L1Map<trading_state_encoders_one::exch::Perp, trading` | `0x2e3a8a0` | foundation L1Map<72B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1976 bytes built, 407 in the node |
| `<trading_state_encoders_one::l1_map::L1Map<trading_state_encoders_one::exch::Perp, trading` | `0x3d24a20` | foundation L1Map<72B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1976 bytes built, 407 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::Px, trading_state_encode` | `0x5138500` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 516 bytes built, 548 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, trading_state_enco` | `0x2385b20` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, trading_state_enco` | `0x37c3db0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, trading_state_enco` | `0x2385b20` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, trading_state_enco` | `0x37c3db0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, alloc::collections` | `0x23876e0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 506 bytes built, 538 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, alloc::collections` | `0x37c3960` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 506 bytes built, 538 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, (usize, trading_st` | `0x23856c0` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::User, (usize, trading_st` | `0x37c2ef0` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::exch::Perp, alloc::vec::` | `0x2388be0` | alloc (rustc-1.95.0-sysroot) _ZN108_$LT$alloc..collections..btree..map..Iter$LT$ (RE-002-node115-rust-vendor-wave5-census) | different body: 500 bytes built, 532 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::exch::Spot, core::option` | `0x2388380` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 516 bytes built, 548 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::exch::Spot, core::option` | `0x37c9030` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 516 bytes built, 548 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::spot::AbstractionKind, a` | `0x238c280` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 513 bytes built, 545 in the node |
| `<alloc::collections::btree::map::Iter<trading_state_encoders_one::spot::AbstractionKind, a` | `0x37c3b80` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 513 bytes built, 545 in the node |
| `<alloc::collections::btree::map::Iter<(u8, usize), alloc::collections::btree::set_val::Set` | `0x238c280` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 513 bytes built, 545 in the node |
| `<alloc::collections::btree::map::Iter<(u8, usize), alloc::collections::btree::set_val::Set` | `0x37c3b80` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 513 bytes built, 545 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/encode.rs`, `serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-state-tree-writers/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-state-tree-writers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
