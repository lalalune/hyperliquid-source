# Move of collateral between the spot balances and a perp DEX (0x55806e0)

- Component: dex-registry; dependencies: none. Issues: #3920, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `75b9149866`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,575 bytes, 1,456 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x55806e0` | 1,575 | main | `<node115_collateral_move::state::State<2928>>::transfer` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

**What the function does** (0x55806e0, 1,575 bytes, state layout with the clearinghouses at +0x1330), read from the node code:

- Arguments: result pointer, state, account, token, source (tag, DEX), target (tag, DEX), optional limit (tag, value). Result: the 112-byte error enum, Ok niche 0x1a2, moved amount at +8.
- The counter at +0x1620 and the account's counter at +0x38 of its row in the map at +0x1520 go up by one and stop at the largest value.
- Source equal to target: Ok(0). Account present in the map at +0x1588: Ok(0). That map is a ring or a tree; the ring search 0x57f8ff0 returns a `Result<usize, usize>` (0 = found), the tree search is inlined.
- 0x5588940 returns the movable amount; the smaller one of it and the limit is moved; 0 gives Ok(0).
- Source is a DEX: its clearinghouse (stride 0x510) must hold the token at +0x58, else error 0x17d with the text "token mismatch". Then 0x54e03e0(state, dex, account, 1, amount); an error becomes 0x17d with the text "move_token to_spot: " and the inner error.
- Target is a DEX: the same check, then 0x54e03e0(state, dex, account, 0, amount). On an error 0x54e11c0(state, source, account, amount) is called before the text "move_token from_spot: " is built; that it undoes the first step is inferred from its arguments and place.

**What the code showed about the source** (inferred):

- The first message is built in a closure (`map_err(|e| ..)?`), the second one in place after the call of 0x54e11c0. The closure is a cold call before the link step and is inlined during ThinLTO. This needs one more test early in the function that disappears after inlining: the model lets the counter helper return a `Result` that is always Ok. Which check the node's source has there is not known.
- The direction and the amount are one enum with a 64-bit tag, `Out(u64)` or `In(u64)`: with a `bool` the only difference is the place of `mov r8d, 1`.

**Stand-ins and build devices**: field names, `Rows`, `Place`, `Delta` and the callees are stand-ins that only have the node's size, offsets, tags and calling convention. Callees are `#[inline(never)]` and may panic. The clearinghouse lookup is in a crate of its own, because the node drops its error with another copy of the drop glue. `vary` calls the function twice with different tokens so that no argument becomes a constant. The function is equal at 2, 4, 8 and 16 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 9 different body; 4 equal body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 469 bytes built, 842 in the node |
| `node115_collateral_move::state::find::<[u64; 23]>` | `0x57f8ff0` | UserOutcome caller vault lookup via VecDeque binary_search_by (RE-010-i3912-user-outcome-vault-lookup) | different body: 67 bytes built, 477 in the node |
| `<node115_collateral_move::state::Counters>::entry` | `0x4ef46d0` | indexmap (2.7.1) IndexMap<20-byte key, 200-byte V, RandomState>::entry (IndexMap (RE-002-node115-p19-indexmap-entry) | different body: 161 bytes built, 394 in the node |
| `<node115_collateral_move::state::State<2928>>::undo` | `0x54e11c0` | check_if_some_a (RE-004-node115-ignored-check-wrappers) | different body: 71 bytes built, 150 in the node |
| `<node115_collateral_move::state::State<2928>>::between` | `0x54e03e0` | nothing | different body: 76 bytes built, 2776 in the node |
| `<node115_collateral_move::state::State<2928>>::movable` | `0x5588940` | nothing | different body: 101 bytes built, 1092 in the node |
| `<node115_collateral_move::state::Entry>::or_default` | `0x582c0a0` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h0 (RE-002-node115-indexmap-wave21-default-link) | different body: 116 bytes built, 252 in the node |
| `core::ptr::drop_in_place<l1err::L1Error>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 469 bytes built, 842 in the node |
| `<l1err::L1Error as core::fmt::Display>::fmt` | `0x46ef710` | action-wire error Display (418 tags) (RE-010-i3912-action-wire-remaining-relocations) | different body: 58 bytes built, 14879 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-collateral-move/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-collateral-move/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
