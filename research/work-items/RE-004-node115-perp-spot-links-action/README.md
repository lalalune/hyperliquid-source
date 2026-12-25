# Action that links perp assets to spot pairs by token name (three copies)

- Component: exchange; dependencies: none. Issues: #3919, #3908, #3927, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a441dfaf94`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (8,403 bytes, 7,917 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2bf9e20` | 2,801 | main | `<perp_spot_links::Exchange<perp_spot_links::AuxNoop>>::link_spots` |
| `0x54dda00` | 2,801 | main | `<perp_spot_links::Exchange<perp_spot_links::AuxLive>>::link_spots` |
| `0x54de500` | 2,801 | main | `<perp_spot_links::Exchange<perp_spot_links::AuxNoop>>::link_spots` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

The three functions are copies of one method on the exchange state. They differ only in the offset of the perp dex vector: pointer at +0x7c8 in 0x2bf9e20 and 0x54de500, at +0x1338 in 0x54dda00.

Owner: `exchange`, as in RE-001-node115-open-lead-rulings (strong, by the order of the neighbouring functions). The locations in spot_meta.rs and clearinghouses.rs inside the body come from inlined functions and do not show the owner.

What the code does (read from the disassembly; names are descriptive, not recovered):

1. It takes the first perp dex of the vector (`get_mut(0).ok_or(0x156).unwrap()`, panic location clearinghouses.rs:17:33; row 0 only) and starts an empty map from asset to optional spot pair.
2. The argument is a map from perp name to optional token name, passed by value. More than 10,000 rows give error 0x158.
3. For each row: a perp name longer than 100 bytes gives error 0x158; 0x421a8b0 turns the name into an asset of the dex, its error is returned.
4. No token name: the asset is stored with `None`. Otherwise 0x4308890 checks the name (its error is returned), and the token is searched by name in the spot metadata at +0x90 (rows of 0x158 bytes, name at +0x30). Not found gives error 0xfa.
5. The token's list of spot pairs (+0x50) is searched for the first pair (32 bytes) whose second token is 0. No such pair, or 0x3c49e70(metadata, pair) true, gives error 0x195.
6. `insert(asset, Some(pair))` (0x2dc1c50 or 0x4dd0660) stores the pair. After the last row 0x38bbd70 is called with the sub-structure at +0x148 of the dex and applies the rows to the `L1Map<u64, u64>` at +0x110 of it (dex +0x258): `Some` inserts, `None` removes; the result is `Ok(())`, tag 0x1a2.

What decided the match:

- The token search counts with an index up to the length and steps the row pointer apart from it: `(0..tokens.len()).zip(tokens.iter()).find(..)` (a `position` over the index range gives the same code). `iter().enumerate()` compares pointers and gives other code. The name is taken as `&String`, so its fields are loaded after the row pointer.
- The functions that stand in for 0x421a8b0, 0x4308890 and 0x3c49e70 must be able to unwind. With a stand-in that cannot unwind the caller keeps the asset in another register.
- The result pointer comes back in rax: the function is reached through a pointer, so its signature is not changed.
- The optional name is checked in its own function (`as_ref().map(..).transpose()`) that LLVM, not rustc, inlines.

Build devices, not claims about the node: five small crates and 16 units; an unused empty `String` in small functions, which keeps rustc from inlining them early; second users of the error's drop glue (`pair`, `any_pair`) and of the map iterators (`walk_diffs`, `drop_rows`); stand-in bodies for the called functions; stand-in types with the observed sizes and offsets. The names of the types, of the crates and of the errors are inferred or invented; the error numbers are observed.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 31 referenced symbols: 14 equal body; 12 different body; 2 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<err::L1Err>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 730 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<err::L1Err>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 730 bytes built, 842 in the node |
| `<base_l1map::L1Map<usize, core::option::Option<usize>>>::insert` | `0x2dc1c50` | foundation L1Map<u64, Option<u64>>::insert [layout stand-in types] (RE-001-i3906-foundation-relocations-wave4) | different body: 387 bytes built, 1129 in the node |
| `<base_l1map::L1Map<usize, core::option::Option<usize>>>::insert` | `0x4dd0660` | foundation L1Map<u64, Option<u64>>::insert [layout stand-in types] (RE-001-i3906-foundation-relocations-wave4) | different body: 387 bytes built, 1129 in the node |
| `<alloc::collections::btree::map::IntoIter<rules::Unval<alloc::string::String>, core::optio` | `0x2440700` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 770 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<rules::Unval<alloc::string::String>, core::optio` | `0x51e0320` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 770 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<usize, core::option::Option<usize>>>::dying_next` | `0x2447830` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 958 bytes built, 938 in the node |
| `<alloc::collections::btree::map::IntoIter<usize, core::option::Option<usize>>>::dying_next` | `0x51da3a0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 958 bytes built, 938 in the node |
| `perp_spot_links::dex_links::apply` | `0x38bbd70` | assets: apply a batch of (u64, Option<u64>) diffs from an owned L1Map to the L1M (RE-010-node115-spot-meta-diff-apply) | different body: 547 bytes built, 652 in the node |
| `core::ptr::drop_in_place<err::L1Err>` | `0x3d08df0` | Action wire error_drop error drop copy (c3d08df0 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 730 bytes built, 842 in the node |
| `core::ptr::drop_in_place<err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 730 bytes built, 842 in the node |
| `rules::asset_by_name` | `0x421a8b0` | perp_meta::asset_by_name (RE-004 i3908-b2 reconstruction; lead l1/src/asset/pdi. (RE-004-i3908-b2-asset-lookups) | different body: 241 bytes built, 284 in the node |
| `rules::check_token_name` | `0x4308890` | nothing | different body: 222 bytes built, 543 in the node |
| `rules::SpotMeta::special` | `0x3c49e70` | Asset metadata for action admission class_pair at (RE-010-node115-admission-spot-classes) | different body: 72 bytes built, 462 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:17:33`, `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-perp-spot-links-action/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-perp-spot-links-action/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
