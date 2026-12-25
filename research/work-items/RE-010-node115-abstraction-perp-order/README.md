# Exchange::with_abstraction, the account wrapper of a perp order (0x2c3a010)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3c2056ce01`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,488 bytes, 1,375 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c3a010` | 1,488 | main-u16 | `Exchange::with_abstraction for a perp order: account class, flag gates, DEX collateral moves around the closure 0x2c3cb80, nested result` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

The same generic function as 0x2c39ab0 and 0x2c3bd50 (packet RE-010-node115-abstraction-wrappers, which lists its steps), here for one order in a perp book. The callers are 0x2c26ca0 (at 0x2c2780f) and 0x2c6a640 (at 0x2c6a905).

Observed differences from those two instances:

- The closure is passed by pointer. It is called at three places as 0x2c3cb80 and owns 0x48 bytes, 0x60 bytes and two references.
- When the rate check 0x239e390 fails, the closure is dropped here: a vector of 72-byte rows at +0x48 and an optional vector of 32-byte rows at +0x60. On unwinding 0x2c83470 does the same.
- The result has 0x80 bytes: a 128-bit tag and 0x70 bytes. The error of the rate check is stored with tag 1; otherwise the result of the closure is returned.

Inferred: that the closure places an order and that the owned data are its parts (see the callers and the older packet RE-006-node115-orderbook-perp-place-closures), and all names.

What decides the code, beyond the points of the first packet: the two moves of a HIP-3 DEX go through a method that drops the error (`move_all`). With `if let Err(e) = .. { drop(e) }` written in place, the drop is an `invoke` in this instance, its continuation is laid out before the second move, and the test of +0x42af is `cmp 0; je` instead of `cmp 1; jne` (2 bytes). For the closures without owned data both forms give the same code.

4, 8, 16 and 32 units give the same code; 2 units do not. Build devices: `weight` functions keep the modules in codegen units of their own; the closure body is a stand-in that is large enough to stay a function. The instance for 0x2c39ab0 is kept as a control and is equal too, but it is registered by the first packet.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 11 different body; 3 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<core::result::Result<core::result::Result<abstraction::state::P` | `0x2c91f80` | Prefix dispatch: entry (RE-001-i3929-action-prefix-dispatch) | different body: 395 bytes built, 37 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2aae850` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 488 in the node |
| `<abstraction::state::Exchange>::place_perp::{closure#0}` | `0x2c3cb80` | nothing | different body: 691 bytes built, 944 in the node |
| `<abstraction::locus::Locus>::row` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 53 bytes built, 367 in the node |
| `<abstraction::locus::Locus>::update` | `0x2a83ef0` | nothing | different body: 131 bytes built, 2718 in the node |
| `<abstraction::locus::Locus>::prepare` | `0x2a88af0` | nothing | different body: 247 bytes built, 406 in the node |
| `<abstraction::locus::Locus>::refresh` | `0x2a88380` | pdi user refresh: inner update, then if the id is in the L1Map<u64> at state +0x (RE-007-i3920-pdi-refresh) | different body: 418 bytes built, 705 in the node |
| `<base_l1::Dexs>::at` | `0x446b370` | dex-registry dex_clearinghouses_get_113 (RE-007-node115-dex-registry-logic-byte- (RE-007-i3920-dex-registry-upper-indexers) | different body: 105 bytes built, 113 in the node |
| `abstraction::state::check_rate` | `0x239e390` | exchange per-user two-period action check: IndexMap entry or_insert_with, two Pe (RE-010-i3919-exchange-user-rate-check) | different body: 66 bytes built, 273 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/exchange/impl_abstraction.rs:279:28`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-abstraction-perp-order/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-abstraction-perp-order/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
