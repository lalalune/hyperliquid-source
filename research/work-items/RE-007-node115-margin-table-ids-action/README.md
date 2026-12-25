# the action that sets the margin tables of named perp assets

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e32e8bb9c3`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (6,333 bytes, 6,028 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c440c0` | 2,111 | main | `Exchange::set_margin_table_ids: checks a map of perp coin name to margin table id and applies it as one batch (dexes at +0x7c0)` |
| `0x55a5f10` | 2,111 | main | `Exchange::set_margin_table_ids: checks a map of perp coin name to margin table id and applies it as one batch (dexes at +0x1330)` |
| `0x55a6750` | 2,111 | main | `Exchange::set_margin_table_ids: checks a map of perp coin name to margin table id and applies it as one batch (second copy, dexes at +0x7c0)` |

Builds: `main` is `harness/Cargo.toml`, 4 units.

Observed in the bytes: the function takes the exchange state and, by pointer, an owned ordered map (32 bytes) from a string to a u32. For every entry it
(1) refuses a name over 100 bytes with error 0x158, (2) takes the text before the first colon, or the empty text, and looks the dex up with it (0x446af70, on the
vector at +0x7c0 or +0x1330 of the state), (3) looks the asset up by the whole name (0x421a8b0), (4) accepts an id below 50 and any other id that is a key of the
map at +0x30 of the dex row, and refuses the rest with error 0x16a, (5) pushes the pair (asset index, id). Only after the whole map has been read does it hand the
vector to the apply routine (0x2c43ef0, 0x55a5d40 or 0x55a5b70, matched in RE-007-i3920-dex-registry-clearinghouses-wave2). One bad entry therefore applies nothing.
The u32 that stands beside error 0x16a is a leftover of the previous entry, not the refused id, as RE-007-node115-margin-search-users already found; the
source here has no payload on that error and compiles to the same store.

Inferred: all names, that the action is the one for margin tables of a perp deployer, and the types behind the offsets.

Forms that decide the code: the map and its owned iterator declare the ring buffer variant first and the tree second (with the tree first, the test of the tree search result is
another compare and jump and one load stands two instructions later);
the dex lookup takes `&String` and not `&str` (with `&str` the name is read once and kept in registers, the node reads it again after the call); the lookup of
dex and asset is a method of its own that returns both, as in RE-010-i3924-action-dispatch-perp-coin-parsers-wave4; the id check lives in the crate below.

Build devices: three crates (map; dex rows and checks; action). The crate with the action is built with 4 codegen units, the two others with 16. The dex lookup,
the asset lookup and the apply routine are `#[inline(never)]` stand-ins with other bodies. `find_char` is a second user of the character search of core and keeps
it out of line. `collect_ids` makes the lower crate share its `RawVec::grow_one`. The unused `String::new()` in `validate` keeps that function out of the MIR of other
crates. The error type, the dex row and the exchange state are stand-in types that reproduce sizes and offsets only.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 8 equal body; 6 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<margin_table_ids::Exchange<margin_table_ids::AuxLive>>::apply_margin_tables` | `0x55a5d40` | dex-registry node115-i3920-dexreg-apply-items-st2-55a5d40 (RE-007-i3920-dex-registry-clearinghouses-wave2) | different body: 134 bytes built, 456 in the node |
| `<margin_table_ids::Exchange<margin_table_ids::AuxNoop>>::apply_margin_tables` | `0x2c43ef0` | dex-registry node115-i3920-dexreg-apply-items-st1-2c43ef0 (RE-007-i3920-dex-registry-clearinghouses-wave2) | different body: 134 bytes built, 456 in the node |
| `<margin_table_ids::Exchange<margin_table_ids::AuxNoop>>::apply_margin_tables` | `0x55a5b70` | dex-registry node115-i3920-dexreg-apply-items-st1-55a5b70 (RE-007-i3920-dex-registry-clearinghouses-wave2) | different body: 134 bytes built, 456 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x5962620` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h6 (RE-002-node115-vecdeque-growth-link) | different body: 38 bytes built, 100 in the node |
| `rules::asset_by_name` | `0x421a8b0` | perp_meta::asset_by_name (RE-004 i3908-b2 reconstruction; lead l1/src/asset/pdi. (RE-004-i3908-b2-asset-lookups) | different body: 195 bytes built, 284 in the node |
| `rules::PerpDexes::by_name` | `0x446af70` | dex-registry dex_clearinghouses_get_by_name_254 (RE-007-node115-dex-registry-log (RE-001-i3920-dex-registry-relocations) | different body: 241 bytes built, 254 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-margin-table-ids-action/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-margin-table-ids-action/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
