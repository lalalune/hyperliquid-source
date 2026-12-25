# Exchange::with_abstraction, the account wrapper of an outcome split (0x2c39080)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `0dc3640a1c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,598 bytes, 2,446 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c39080` | 2,598 | main-u16 | `Exchange::with_abstraction for an outcome split: account class, flag gates, rate check, DEX collateral moves around request 0x3c00da0, plan 0x3c025e0 ` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

The function is a sibling of 0x2c39ab0 (packet RE-010-node115-abstraction-wrappers, contained here as a control that stays equal) and of 0x2c3a010 (RE-010-node115-abstraction-perp-order): it runs an action of an account and, depending on the account class, brings collateral to the right DEX before the action and takes the rest back afterwards. Here the action is not a function of its own, it is inlined at four places.

What the node code shows of the action:

1. The counter at +0x58 of the state is incremented before and decremented after it, both saturating.
2. `0x3c00da0(ret, state+0xd8, &copy of the 20-byte user, id, amount, state+0x80)` returns 24 bytes or a status byte. A status becomes the error with tag 0x193.
3. `0x3c025e0(ret, state+0xd8, &24 bytes)` returns a plan of 0xe0 bytes; first word 3 means no plan, 4 means a refusal with a status byte.
4. A plan is applied by 0x2c25160. The step is 0x28fbb90, called at the two places of the from-main route (+0x7dc for DEX 0, where nothing is transferred, and +0x827 after the transfer 0x2a83ef0) and inlined at the other two (the shared account, whose action starts at +0x166, and the direct route, from +0x207). The result has tag 0x1a2 and the status byte, 0x25 for success.

Inferred: all names, and the reading of the three steps as request, plan and settlement.

What decided the match:

- `?` on the first result with a `From` conversion. Its one temporary of 24 bytes lives across the call and keeps the argument copy out of the large stack slot; `map_err` gives two such temporaries, a `match` none.
- The registry at +0xd8 has a cell in the model (the same at +0x80 has the same effect). The node reloads the counter after a refused request, so the compiler could not exclude that the call changes it.
- The rate check, the token and the place are computed before the dispatch over the three routes.
- The first copy of the user is written as 16 and then 4 bytes, an ordinary copy as 4 and then 16. The model writes it through `map(|byte| byte)`. This only stands for a source form that is not known.

Build devices: 16 codegen units, modules with weight so that they stay units of their own, `#[inline(never)]` stand-ins for the callees (only their signatures are modelled), extra calls with varied arguments, a base crate for the error, the DEX list and the outcome registry. The harness is compiled, never run.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 17 referenced symbols: 12 different body; 3 equal body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2aae850` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 488 in the node |
| `<base_l1::Dexs>::at` | `0x446b370` | dex-registry dex_clearinghouses_get_113 (RE-007-node115-dex-registry-logic-byte- (RE-007-i3920-dex-registry-upper-indexers) | different body: 105 bytes built, 113 in the node |
| `<base_l1::Outcomes>::split_plan` | `0x3c025e0` | Registry::split_plan: plan that splits an amount into both sides of an outcome ( (RE-007-node115-outcome-split-plan) | different body: 75 bytes built, 498 in the node |
| `<base_l1::Outcomes>::request` | `0x3c00da0` | nothing | different body: 79 bytes built, 996 in the node |
| `<abstraction::locus::Locus>::row` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 53 bytes built, 367 in the node |
| `<abstraction::locus::Locus>::update` | `0x2a83ef0` | bound to symbol /^_RNvMs_NtCs[0-9A-Za-z]+_11abstraction5locusNtB4_5Locus6update( (RE-010-node115-abstraction-perp-counted) | different body: 278 bytes built, 2718 in the node |
| `<abstraction::locus::Locus>::prepare` | `0x2a88af0` | Exchange::begin_user_abstraction Direct, 406 B) (RE-007-i3920-dex-registry-abstraction-wave2) | different body: 247 bytes built, 406 in the node |
| `<abstraction::locus::Locus>::refresh` | `0x2a88380` | pdi user refresh: inner update, then if the id is in the L1Map<u64> at state +0x (RE-007-i3920-pdi-refresh) | different body: 418 bytes built, 705 in the node |
| `abstraction::abstraction::apply` | `0x2c25160` | nothing | different body: 69 bytes built, 5168 in the node |
| `abstraction::limits::check_rate` | `0x239e390` | exchange per-user two-period action check: IndexMap entry or_insert_with, two Pe (RE-010-i3919-exchange-user-rate-check) | different body: 186 bytes built, 273 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/exchange/impl_abstraction.rs:279:28`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-abstraction-outcome/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-abstraction-outcome/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
