# Exchange::with_abstraction, the account wrapper of vaultTransfer (0x2c39ab0) and withdraw3 (0x2c3bd50)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d400a8a476`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,748 bytes, 2,545 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c39ab0` | 1,374 | main-u16 | `Exchange::with_abstraction for vaultTransfer: account class, flag gates, DEX collateral moves around the handler 0x2c3f5e0` |
| `0x2c3bd50` | 1,374 | main-u16 | `Exchange::with_abstraction for withdraw3: account class, flag gates, DEX collateral moves around the handler 0x2c3edb0` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

Both functions are instances of one generic function of `l1/src/exchange/impl_abstraction.rs` (path from the panic location at 279:28). It runs an action of a user and, depending on the class of the account, brings collateral to the right DEX before the action and takes the rest back afterwards. The two instances differ only in the handler that they call: 0x2c3f5e0 for 0x2c39ab0 (caller 0x283c6b0, vaultTransfer) and 0x2c3edb0 for 0x2c3bd50 (caller 0x246cd10, withdraw3).

Observed in the node code:

1. The row of the user is read (0x2a8a770); byte +0x3c is the class (0 to 4, `UserState.a`).
2. Only the handler runs when: the class is 4 and bit 0 of +0x7b8 is set; the class is not 4 and bit 0 of +0x7b9 is set; the class is 0 or 1; or the class is 2 and one of these holds: the tag of the kind argument is 0 or 1, the byte +0x42af is not 1, the asset argument is a token, the DEX is 0.
3. Class 2 otherwise: the word +0x58 of the DEX (0x446b370) is its token; 0x2a83ef0 moves from DEX 0 (token 0) or from spot (any other token) to the DEX, the handler runs, and if +0x42af is still 1 the same move is made backwards. Errors of the moves are dropped.
4. Classes 3 and 4: the rate check 0x239e390 runs first and its error is returned. The token is the word +0x58 of `dexs[dex]` (an error with tag 0x156 is unwrapped at clearinghouses.rs:11:29) or the token of the asset argument. Then 0x2a88af0 (user, token, place, kind, class == 4), the handler, and for class 4 0x2a88380, for class 3 0x2a83ef0 back to spot with the error dropped.
5. The result of the handler is returned in every case.

Both callers pass DEX 0, a kind with tag 0, and references to the user and to the action; they also pass a source location (vault_transfer.rs:27:18, withdraw3.rs:17:22) that the function does not read, so it is `track_caller`.

Inferred: all names, the meaning of the flags and of the classes, and that the callees are methods of the first field of the state (`Locus`).

What made the code equal, after the constant-DEX instance 0x2c3c800 of RE-001-i3925-vaults-create-vault: (a) the decision is a value (`Route`) and the handler alone is called at one place; with several places the live range of the state pointer is longer and r14 and r15 are exchanged; (b) the DEX of the asset is taken before the row is read, and the class 2 test is `match (dex, flag)` with the kind as a guard; then flag and asset are tested together and after the kind; (c) the move back to spot is a method of another codegen unit that is inlined here: its error is dropped by 0x2aae850, the drop glue of that unit, the other errors by 0x2c94f00.

Build devices: `weight` functions keep the modules in codegen units of their own. 2, 4, 8, 16 and 32 units give the same code; 1 unit does not. The handlers, the rate check and the methods of `Locus` other than `give_back` are stand-ins with the right signatures and are not compared.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 11 different body; 2 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2aae850` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 488 in the node |
| `<abstraction::locus::Locus>::row` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 53 bytes built, 367 in the node |
| `<abstraction::locus::Locus>::update` | `0x2a83ef0` | nothing | different body: 131 bytes built, 2718 in the node |
| `<abstraction::locus::Locus>::prepare` | `0x2a88af0` | nothing | different body: 247 bytes built, 406 in the node |
| `<abstraction::locus::Locus>::refresh` | `0x2a88380` | pdi user refresh: inner update, then if the id is in the L1Map<u64> at state +0x (RE-007-i3920-pdi-refresh) | different body: 418 bytes built, 705 in the node |
| `<base_l1::Dexs>::at` | `0x446b370` | dex-registry dex_clearinghouses_get_113 (RE-007-node115-dex-registry-logic-byte- (RE-007-i3920-dex-registry-upper-indexers) | different body: 105 bytes built, 113 in the node |
| `abstraction::abstraction::transfer` | `0x2c3f5e0` | nothing | different body: 69 bytes built, 8487 in the node |
| `abstraction::abstraction::withdraw` | `0x2c3edb0` | withdraw3 handler (DEX list at +0x7c0, Bridge2 at +0xba0), called from (RE-001-i (RE-001-i3925-vaults-withdraw3) | different body: 79 bytes built, 1498 in the node |
| `abstraction::state::check_rate` | `0x239e390` | exchange per-user two-period action check: IndexMap entry or_insert_with, two Pe (RE-010-i3919-exchange-user-rate-check) | different body: 66 bytes built, 273 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/exchange/impl_abstraction.rs:279:28`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-abstraction-wrappers/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-abstraction-wrappers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
