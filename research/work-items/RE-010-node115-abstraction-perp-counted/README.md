# Exchange::with_abstraction_counted, the account wrapper of a perp order that is counted but not limited (0x2c3c2b0)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1f5cb5c765`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,356 bytes, 1,243 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c3c2b0` | 1,356 | main-u7 | `Exchange::with_abstraction, counted form, for a perp order: account class, flag gates, action counter, DEX collateral moves around the closure 0x2c3cf` |

Builds: `main-u7` is `harness/Cargo.toml`, 7 units.

The function is a sibling of 0x2c3a010 (packet RE-010-node115-abstraction-perp-order) and of 0x2c39ab0 and 0x2c3bd50 (packet RE-010-node115-abstraction-wrappers): it runs an action of an account and, depending on the account class, brings collateral to the right DEX before the action and takes the rest back afterwards. The conditions, the order of the calls and the moves are the same as there. The harness contains 0x2c3a010 and 0x2c39ab0 as controls (equal at 8 units, not cases here).

What is different in the node code of this instance:

1. In the branch of the classes 3 and 4 there is no rate check (0x239e390 in 0x2c3a010) and no early return of its error. In its place the word +0xaa8 of the state is incremented with saturation, the user is looked up in the map at +0x9b0 (hash 0x2b6e540, `IndexMap::entry` 0x26f7eb0, `or_default` 0x26f6ff0) and the word +0x30 of the entry is incremented with saturation. The out-of-line function 0x239e4b0 (packet RE-010-node115-exchange-user-action-count) does the same.
2. The result of the closure (112 bytes) is returned as it is, not inside a second `Result`.
3. The action is the closure 0x2c3cf30, which gets the result place, its environment and the state. Its body is not modelled; the harness has an opaque stand-in with the same signature.

Inferred: all names, that the word +0x30 counts actions of the user, and that the counting step is a function of its own that is inlined here. The value type of the map (200 bytes, two periods with the chrono date word 0xf6401a) is a stand-in of the right size.

Build devices: 7 codegen units; five functions named `weight` with `black_box` fillers and a module of other `IndexMap` tables, which keep the modules in units of their own; `inline(never)` stand-ins for the callees; a second user of the hash function (`reset`). At 16 units the same source gives 1,383 bytes: the user key is copied to the stack before the hash call and the map pointer is not kept across it.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 17 referenced symbols: 12 different body; 4 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<base_l1::User, abstraction::locus::Usage>>::hash::<base_l1::User>` | `0x2b6e540` | indexmap (2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h01cd9dd91fb5 (RE-002-node115-indexmap-hash-calls-link) | different body: 388 bytes built, 363 in the node |
| `core::ptr::drop_in_place::<core::result::Result<abstraction::state::Placed, base_l1::err::` | `0x2c92440` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 396 bytes built, 20 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 498 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2aae850` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 488 in the node |
| `<abstraction::state::Exchange>::place_perp_counted::{closure#0}` | `0x2c3cf30` | nothing | different body: 679 bytes built, 936 in the node |
| `<base_l1::Dexs>::at` | `0x446b370` | dex-registry dex_clearinghouses_get_113 (RE-007-node115-dex-registry-logic-byte- (RE-007-i3920-dex-registry-upper-indexers) | different body: 105 bytes built, 113 in the node |
| `<abstraction::locus::Locus>::row` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 53 bytes built, 367 in the node |
| `<abstraction::locus::Locus>::update` | `0x2a83ef0` | bound to symbol /^_RNvMNtCs[0-9A-Za-z]+_11abstraction5locusNtB2_5Locus6update(\. (RE-010-node115-abstraction-perp-order) | different body: 235 bytes built, 2718 in the node |
| `<abstraction::locus::Locus>::prepare` | `0x2a88af0` | bound to symbol /^_RNvMNtCs[0-9A-Za-z]+_11abstraction5locusNtB2_5Locus7prepare(\ (RE-010-node115-abstraction-perp-order) | different body: 247 bytes built, 406 in the node |
| `<abstraction::locus::Locus>::refresh` | `0x2a88380` | pdi user refresh: inner update, then if the id is in the L1Map<u64> at state +0x (RE-007-i3920-pdi-refresh) | different body: 418 bytes built, 705 in the node |
| `<indexmap::map::core::entry::Entry<base_l1::User, abstraction::locus::Usage>>::or_default` | `0x26f6ff0` | indexmap 2.7.1 Entry<[u8; 20], V232>::or_default, 1,158 B) (RE-002-i11389-vendor-wave5) | different body: 229 bytes built, 1158 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/exchange/impl_abstraction.rs:279:28`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-abstraction-perp-counted/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-abstraction-perp-counted/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
