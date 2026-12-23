# RE-010 · Library clones and one derived clone behind the exchange state clone

- Component: action-wire, foundation; dependencies: rust-alloc, rust-core, vendored-crates. Issues: #3919, #3912, #11390, #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `15faea33ad`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 33 complete functions of the node (23,254 bytes, 22,047 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x25158d0` | 377 | main-u8 | `ring iterator fold, rows (ReferenceOracleKey, ErrDurGuard)` |
| `0x2516b70` | 374 | main-u8 | `ring iterator fold, rows (Perp, DeterministicEma)` |
| `0x2518060` | 352 | main-u8 | `ring iterator try_fold, rows (ReferenceOracleKey, ErrDurGuard)` |
| `0x4509ec0` | 374 | main-u8 | `ring iterator fold, second copy, rows (Perp, DeterministicEma)` |
| `0x450d100` | 426 | main-u3 | `ring iterator try_fold, rows (Token, Aqav2TokenInfo)` |
| `0x4ed18a0` | 561 | maps | `indexmap 2.7.1 IndexMap::clone, rows (Perp, Hip3DeployerFeeState)` |
| `0x4ed3810` | 519 | maps | `indexmap 2.7.1 IndexMap::clone, rows (User, AbstractionCounters)` |
| `0x4fd4ca0` | 400 | main-u4 | `cloned ring iterator fold, rows (ReferenceOracleKey, ReferenceOracleConfigChange)` |
| `0x4fd5ac0` | 417 | main-u4 | `cloned ring iterator fold, rows (CValidator, PublisherVisorVersionReport)` |
| `0x4fd5d70` | 399 | main-u4 | `cloned ring iterator fold, rows (User, Option<StarUserState>)` |
| `0x4fd63a0` | 805 | main-u4 | `cloned ring iterator try_fold, rows (User, ValidatorState)` |
| `0x4fd68d0` | 507 | main-u4 | `cloned ring iterator try_fold, rows (TwapId, TwapState)` |
| `0x4fd95a0` | 759 | main-u4 | `cloned ring iterator try_fold, rows ((), UniqueKeyState<(), CValidator, CValidator, ()>)` |
| `0x4fda120` | 791 | main-u4 | `cloned ring iterator try_fold, rows (H160, UniqueKeyState<(), H160, NoVoter, Time>)` |
| `0x4fdb420` | 808 | main-u4 | `cloned ring iterator try_fold, rows (User, BoleUserState)` |
| `0x4fdb8a0` | 785 | main-u4 | `cloned ring iterator try_fold, rows (ReferenceOracleKey, MedianStreamTracker<Px>)` |
| `0x4fdc220` | 517 | main-u4 | `cloned ring iterator try_fold, rows (TwapId, WaitingTwap)` |
| `0x4fdc5b0` | 288 | main-u4 | `cloned ring iterator try_fold, rows (BoleToken, LegMap<UserTokenLegState>)` |
| `0x4fe02d0` | 338 | main-u4 | `cloned ring iterator try_fold, rows (User, Option<StarUserState>)` |
| `0x4fe1290` | 482 | main-u4 | `cloned ring iterator try_fold, rows (Time, EthEventId)` |
| `0x4fe1c00` | 823 | main-u4 | `cloned ring iterator try_fold, rows (Validator, ValidatorState)` |
| `0x4fe2980` | 424 | main-u4 | `cloned ring iterator try_fold, rows (CValidator, PublisherVisorVersionReport)` |
| `0x50f4170` | 360 | main-u4 | `slice iterator try_fold of a ring clone, rows (BoleToken, Reserve)` |
| `0x50f4580` | 1,520 | main-u4 | `slice iterator try_fold of a ring clone, rows (TemplateId, Template)` |
| `0x50f8a80` | 1,282 | main-u4 | `slice iterator try_fold of a ring clone, rows (User, Vault)` |
| `0x5205d50` | 665 | main-u4 | `ActionTracker::clone (derived; type and field names inferred)` |
| `0x5211940` | 1,764 | main-u4 | `BTreeMap::clone::clone_subtree, rows (User, BoleUserState)` |
| `0x521ff50` | 1,288 | main-u4 | `BTreeMap::clone::clone_subtree, rows (TwapId, WaitingTwap)` |
| `0x5233ae0` | 1,384 | main-u4 | `BTreeMap::clone::clone_subtree, rows (TwapId, TwapState)` |
| `0x5234050` | 1,678 | main-u4 | `BTreeMap::clone::clone_subtree, rows (BoleToken, Reserve)` |
| `0x561c990` | 260 | main-u4 | `row clone closure of a ring clone, rows (BoleToken, Reserve)` |
| `0x561de40` | 955 | main-u8 | `row clone closure of a ring clone, rows (User, Vault)` |
| `0x561e320` | 572 | main-u8 | `row clone closure of a ring clone, rows (Perp, Annotation)` |

Builds: `maps` is `harness/Cargo.toml`, 2 units; `main-u8` is `harness/Cargo.toml`, 8 units; `main-u3` is `harness/Cargo.toml`, 3 units; `main-u4` is `harness/Cargo.toml`, 4 units.

## What these functions are

The node clones its exchange state in 0x55ea030 (40,220 bytes, not matched here). That clone and the clones of the rows below it call library code for each map of the state: `BTreeMap::clone::clone_subtree`, `VecDeque::clone` with its row loops, and `IndexMap::clone`. This packet has 32 such library instances and one derived clone, `ActionTracker::clone` (0x5205d50, 665 bytes).

The harness is one crate with the types of the exchange state and a single function, `snapshot`, that clones the whole state. All instances below come out of that one clone, except the two `IndexMap::clone` (see below).

## Observed

- The clone 0x5b45e30 reads rows of 0x510 bytes. The field offsets it reads are written as compile-time checks in `src/oracle_hip3.rs`; the offsets of the outer state are in `src/exchange.rs` and `src/locus.rs` (from RE-008-abci-state-fields-115 and RE-008-locus-msc-fields-115).
- The order of the calls in 0x55ea030, 0x5b45e30 and 0x5b41380 follows the order of the fields in the harness types, because a derived clone runs in declaration order. The exception is the EVM state in 0x55ea030: the node has other calls there, the harness has a stand-in.
- 0x4ed3810 copies rows of 0xe8 bytes with the 200-byte value first, then the hash, then the 20-byte key. 0x4ed18a0 copies rows of 48 bytes whole.

## Inferred

- All type and field names. They come from the packets RE-008-fam-a-order-decoders (`state/l`, the source of most types), RE-007-i3920-dex-metadata-reader and RE-007-node115-dex-registry-identity-batch-9 (the rows of the deployed perpetual dexes).
- The type arguments of the library functions are examples that compile to the same bytes.
- `Hip3DeployerFeeState` is `Copy`: with a plain `Clone` the row loop of 0x4ed18a0 became a separate function (measured at 16 units).

Stand-ins: `HyperEvmStandIn` (0xbb8 bytes), `OhStandIn`, `UstUserState` (64 bytes), the `u64` key of `ValidatorL1VoteTracker.at2`, and `Action` (226 variants of 240 bytes with an out-of-line clone and drop). None of the functions here contains code of a stand-in.

## Build devices

- Codegen-unit counts. The count decides which loops stay separate functions. A sweep over 1 to 64 units gave the four builds used here. The counts are a choice of this harness, not a claim about the node's build.
- `snapshot` is used as a function pointer, `#[inline(never)]`.
- The feature `maps` builds only the clones of index maps with plain rows, 14 of them behind function pointers. With the two registered ones alone, no count from 1 to 8 units gave the node's bodies.
- The global allocator is tikv-jemallocator 0.6.0, as in the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 55 referenced symbols: 31 equal body; 18 different body; 3 static or table; 2 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<indexmap::map::core::IndexMapCore<exchange_clone::User, exchang` | `0x4e4d890` | core::ptr::drop_in_place<indexmap::map::IndexMap<alt_trading_json_w2::User,alt_t (RE-010-alt-trading-state-json-trackers-and-value) | different body: 180 bytes built, 192 in the node |
| `core::ptr::drop_in_place::<indexmap::map::core::IndexMapCore<exchange_clone::User, exchang` | `0x4e4f120` | core::ptr::drop_in_place::<indexmap::IndexMap<K, V>> for 232-byte trivially drop (RE-001-node115-indexmap-copy-bucket-drop) | different body: 178 bytes built, 190 in the node |
| `core::ptr::drop_in_place::<exchange_clone::book::BoleUserState>` | `0x51c3ea0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-hashbrown-wave20-enums-link) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<exchange_clone::book::BoleUserState>` | `0x4c32a80` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-hashbrown-wave20-enums-link) | different body: 43 bytes built, 171 in the node |
| `<alloc::collections::vec_deque::VecDeque<(exchange_clone::CValidator, exchange_clone::smal` | `0x5834be0` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 917 bytes built, 923 in the node |
| `<alloc::collections::vec_deque::VecDeque<(exchange_clone::CValidator, exchange_clone::Wei)` | `0x582e850` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-hashbrown-residual-sequences-link) | different body: 1247 bytes built, 1250 in the node |
| `<alloc::collections::vec_deque::VecDeque<(exchange_clone::User, exchange_clone::EpochDeleg` | `0x58328b0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 917 bytes built, 923 in the node |
| `<alloc::collections::vec_deque::VecDeque<(exchange_clone::User, exchange_clone::Wei)> as c` | `0x582fba0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 1247 bytes built, 1250 in the node |
| `<alloc::collections::vec_deque::VecDeque<(alloc::string::String, exchange_clone::votes::Ke` | `0x5841080` | alloc (rustc-1.95.0-sysroot) _ZN91_$LT$alloc..collections..vec_deque..VecDeque$L (RE-002-node115-hashbrown-wave20-deque-link) | different body: 899 bytes built, 905 in the node |
| `<alloc::collections::vec_deque::VecDeque<(exchange_clone::exch::BoleToken, exchange_clone:` | `0x5853850` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 914 bytes built, 920 in the node |
| `<alloc::collections::vec_deque::VecDeque<((), exchange_clone::ValueState<exchange_clone::C` | `0x5857570` | alloc (rustc-1.95.0-sysroot) VecDeque::clone of L1Map-style rows [stand-in types (RE-010-i3919-exchange-l1map-row-clones) | different body: 911 bytes built, 1105 in the node |
| `<alloc::collections::vec_deque::VecDeque<((), exchange_clone::ValueState<exchange_clone::H` | `0x584eee0` | alloc (rustc-1.95.0-sysroot) VecDeque::clone of L1Map-style rows [stand-in types (RE-010-i3919-exchange-l1map-row-clones) | different body: 911 bytes built, 1105 in the node |
| `<alloc::collections::vec_deque::VecDeque<((), exchange_clone::UniqueKeyState<(), exchange_` | `0x58495e0` | alloc (rustc 1.95.0 sysroot) clone for a row layout [stand-in types; caller not  (RE-001-node115-alt-l1map-wrapped-copies) | different body: 1155 bytes built, 1197 in the node |
| `<alloc::collections::btree::map::BTreeMap<exchange_clone::User, exchange_clone::book::Bole` | `0x51b14a0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | different body: 242 bytes built, 1069 in the node |
| `<alloc::collections::btree::map::BTreeMap<exchange_clone::TwapId, exchange_clone::book::Wa` | `0x51ba870` | alloc (rustc-1.95.0-sysroot) _ZN99_$LT$alloc..collections..btree..map..BTreeMap$ (RE-002-node115-hashbrown-collections-drop-link) | different body: 845 bytes built, 139 in the node |
| `<alloc::collections::btree::map::BTreeMap<exchange_clone::TwapId, exchange_clone::book::Tw` | `0x51ba700` | alloc (rustc-1.95.0-sysroot) _ZN99_$LT$alloc..collections..btree..map..BTreeMap$ (RE-002-node115-hashbrown-collections-drop-link) | different body: 845 bytes built, 139 in the node |
| `<alloc::collections::btree::map::BTreeMap<exchange_clone::exch::BoleToken, exchange_clone:` | `0x51b2af0` | alloc (rustc-1.95.0-sysroot) _ZN99_$LT$alloc..collections..btree..map..BTreeMap$ (RE-002-node115-hashbrown-collections-drop-link) | different body: 849 bytes built, 139 in the node |
| `<hashbrown::table::HashTable<usize> as core::clone::Clone>::clone` | `0x4ecf350` | hashbrown (0.12.3,0.15.2,0.16.1,0.17.2) _ZN76_$LT$hashbrown..raw..RawTable$LT$T$ (RE-002-node115-indexmap-wave5-collections-link) | different body: 423 bytes built, 436 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-state-clones/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-state-clones/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
