# MessagePack writer of an order core into an owned vector (0x449a870, 0x5195870)

- Component: orderbook; dependencies: none. Issues: #3915, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bdbb5d9ce5`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,740 bytes, 2,590 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x449a870` | 1,370 | core | `<state_rmp::order_core::OrderCore<state_rmp::book::PerpMarket> as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::v` |
| `0x5195870` | 1,370 | core | `<state_rmp::order_core::OrderCore<state_rmp::book::PerpMarket> as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::v` |

Builds: `core` is `harness/Cargo.toml`, 7 units, flags `['--cfg=coremod', '--cfg=l1book', '--cfg=n_abs', '--cfg=n_abs2', '--cfg=n_bridge', '--cfg=n_cstk', '--cfg=n_dex', '--cfg=n_evm', '--cfg=n_fee', '--cfg=n_kind', '--cfg=n_locus', '--cfg=n_msc', '--cfg=n_pbook', '--cfg=n_perp', '--cfg=n_rate', '--cfg=n_sbook', '--cfg=n_spot', '--cfg=n_stk', '--cfg=n_tifs', '--cfg=n_ust', '--cfg=n_vault', '--cfg=n_vtg', '--cfg=o_abs', '--cfg=o_agent', '--cfg=o_bools', '--cfg=o_core', '--cfg=o_cstk', '--cfg=o_dex', '--cfg=o_evm', '--cfg=o_fee', '--cfg=o_fees', '--cfg=o_fusers', '--cfg=o_kinds', '--cfg=o_msc', '--cfg=o_pbook', '--cfg=o_perp', '--cfg=o_props', '--cfg=o_ptwap', '--cfg=o_pusers', '--cfg=o_rate', '--cfg=o_rate2', '--cfg=o_sbook', '--cfg=o_scales', '--cfg=o_spot', '--cfg=o_stk', '--cfg=o_susers', '--cfg=o_tifs', '--cfg=o_twap', '--cfg=o_ust', '--cfg=o_vault', '--cfg=ootbook', '--cfg=sidemod', '--cfg=tifmod', '--cfg=timebook', '--cfg=volmod', '--cfg=w_book', '--cfg=w_core', '--cfg=w_exch', '--cfg=w_positions', '--cfg=w_side', '--cfg=w_small', '--cfg=w_tif', '--cfg=w_trackers', '--cfg=partmod']`.

## What the functions do

0x449a870 and 0x5195870 (1,370 bytes each, two copies) write the core of an order through rmp-serde 1.3.0 in the named form, into a serializer that
owns its `Vec<u8>`. Callers of the first copy: two trailing stop records (0x38cc0a0, 0x38cc570), the trigger order record 0x449cd00 and the wrapper
0x44fa140, which writes the key `c` of a resting order first. The borrowed twins 0x449add0 and 0x5195dd0 are in RE-002-i11389-p18-ordercore-rmp.

Observed in the node (key, offset, how it is written; the offsets are those of the written record):

| Key | Offset | Left out when | Writer in 0x449a870 |
| --- | --- | --- | --- |
| t | 0x98 (u64) | 0 | in place |
| S | 0 (tag), 8 (u64) | tag 0 | in place |
| r | 0xa0 (bool) | false | in place |
| R | 0x10 | three tests (0x10, 0x20, 0x40) | 0x44fcc00, 849 bytes, one caller |
| d | 0x48, 0x50 | 0x48 is 0 | 0x44f91e0, 2,183 bytes, one caller |
| c | 0xa1 (tag), 0xa2 (16 bytes) | tag 0 | 0x44f6bf0 |
| b | 0x58 | 0x58 is i64::MIN | 0x44fa020 |
| s | 0xb2 (byte) | always written | 0x3d52a40 |
| l | 0x90 (u64) | always written | in place |

## What decided the match

- The crate is that of RE-002-node115-state-rmp-book-orders. There `OrderCore::serialize` was always inlined into its field writer.
- `coremod`: `OrderCore` is declared in a module of its own, with statements as weight. It then is a function with several callers, 1,661 bytes long.
- `partmod`: the types of `R` and `d` are declared in that module too. Their own `serialize` has one caller, the field writer, so it is inlined there; the
  field writer becomes too large for `OrderCore` and stays a call, as in the node, where 0x44fcc00 and 0x44f91e0 contain the whole record and enum.
  With the types in the module of the book both field writers are in place and the function has 1,661 bytes.
- 7 codegen units and a set of optional parts (flags in cases.json): other records of the saved state that use the same writers (`n_*` through
  `to_vec_named`, `o_*` through a serializer that owns its vector), modules with plain statements as weight (`w_*`) and types declared in another module.
  `hlm search` found the set; it was not reduced, so not every part is known to be needed.

Inferred: all type and field names and the meaning of the fields. The unit count, weights, module placement and the choice of the written parts are build
devices and not claims about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 18 equal body; 2 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x43bd910` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x5963a10` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-state-rmp-order-core/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-state-rmp-order-core/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
