# Account wrappers of a spot order, limited (0x2c3b470) and counted (0x2c3a5e0)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1986ab2230`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (4,323 bytes, 4,085 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c3a5e0` | 2,059 | main-u6 | `Exchange, impl_abstraction.rs: spot order of an account with shared collateral, counted form: class, flag gates, action counters, collateral moves aro` |
| `0x2c3b470` | 2,264 | main-u6 | `Exchange, impl_abstraction.rs: spot order of an account with shared collateral, limited form: class, flag gates, rate check, collateral moves around 0` |

Builds: `main-u6` is `harness/Cargo.toml`, 6 units.

Both functions run a spot order (0x22e8390, not modelled) for an account and, depending on the account class at +0x3c of its row, bring collateral to the right DEX first and take the rest back afterwards. The conditions and the moves are those of 0x2c39ab0, 0x2c3a010 and 0x2c3c2b0 (packets RE-010-node115-abstraction-wrappers, ..-abstraction-perp-order, ..-abstraction-perp-counted).

What the node code shows:

1. The order arrives as one value of 0xb8 bytes: words at +0, the second part at +0x48 (the only part with a destructor, 0x2c83470), and two references at +0xa8 (the 20-byte user that is passed on) and +0xb0 (one byte).
2. Around each call of 0x22e8390 the counter at +0x58 of the state is raised and lowered with saturation.
3. 0x2c3b470 calls the rate check 0x239e390 for an account of class 3 or 4 and returns its error. 0x2c3a5e0 has no check there: it raises +0xaa8 of the state and +0x30 of the row in the map at +0x9b0.
4. The order is placed at three places: alone, after a move of collateral to the order's DEX (0x2a83ef0; from the main DEX when the collateral token at +0x58 of the DEX is 0, otherwise from place tag 0, read as spot), and after 0x2a88af0. In 0x2c3a5e0 the two references are read after the counter is raised at all three. In 0x2c3b470 this holds only for the order alone; at the other two places they are read before.

How the harness reaches this: the wrappers are written for the order itself and not as a generic function over a closure. The generic form of the other packets gives the same length and differs only in the order of item 4 (37 and 111 bytes). The macro argument `late` or `early` states that order per place. This is a finding about the machine code; whether the original source has a closure, a trait or a method there is not known.

Inferred: all names, the variants of `Kind`, `Asset` and `Class`, and the type of the byte behind the second reference. Callees are stand-ins with the right signature. Build devices: 6 codegen units (7 also fits), `#[inline(never)]` on callees and on the two wrappers, filler functions `weight` and the tables of `tables.rs` that keep units apart, and varied extra calls in `actions.rs` that keep the signatures of the callees. The harness is compiled and never run.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 13 different body; 5 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<core::result::Result<core::result::Result<abstraction::state::S` | `0x2c92600` | Prefix dispatch: entry (RE-001-i3929-action-prefix-dispatch) | different body: 25 bytes built, 37 in the node |
| `core::ptr::drop_in_place::<core::result::Result<abstraction::state::SpotPlaced, base_l1::e` | `0x2c92f20` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 1 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 396 bytes built, 20 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2aae850` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 488 in the node |
| `<base_l1::Dexs>::at` | `0x446b370` | dex-registry dex_clearinghouses_get_113 (RE-007-node115-dex-registry-logic-byte- (RE-007-i3920-dex-registry-upper-indexers) | different body: 105 bytes built, 113 in the node |
| `<abstraction::locus::Locus>::row` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 53 bytes built, 367 in the node |
| `<abstraction::locus::Locus>::update` | `0x2a83ef0` | bound to symbol /^_RNvMs_NtCs[0-9A-Za-z]+_11abstraction5locusNtB4_5Locus6update( (RE-010-node115-abstraction-perp-counted) | different body: 250 bytes built, 2718 in the node |
| `<abstraction::locus::Locus>::prepare` | `0x2a88af0` | Exchange::begin_user_abstraction Direct, 406 B) (RE-007-i3920-dex-registry-abstraction-wave2) | different body: 247 bytes built, 406 in the node |
| `<abstraction::locus::Locus>::refresh` | `0x2a88380` | pdi user refresh: inner update, then if the id is in the L1Map<u64> at state +0x (RE-007-i3920-pdi-refresh) | different body: 418 bytes built, 705 in the node |
| `<indexmap::map::core::entry::Entry<base_l1::User, abstraction::locus::Usage>>::or_default` | `0x26f6ff0` | indexmap 2.7.1 Entry<[u8; 20], V232>::or_default, 1,158 B) (RE-002-i11389-vendor-wave5) | different body: 229 bytes built, 1158 in the node |
| `abstraction::abstraction::spot_order` | `0x22e8390` | bound to symbol /^_RNvNtCs[0-9A-Za-z]+_11abstraction11abstraction10spot_order(\. (RE-010-node115-abstraction-spot-orders) | different body: 166 bytes built, 7869 in the node |
| `abstraction::limits::check_rate` | `0x239e390` | exchange per-user two-period action check: IndexMap entry or_insert_with, two Pe (RE-010-i3919-exchange-user-rate-check) | different body: 186 bytes built, 273 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/exchange/impl_abstraction.rs:279:28`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-abstraction-spot-orders/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-abstraction-spot-orders/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
