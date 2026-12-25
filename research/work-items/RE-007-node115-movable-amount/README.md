# Amount of collateral that can move between the spot balances and a perp DEX (0x5588940)

- Component: dex-registry; dependencies: none. Issues: #3920.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `03bddc8a0a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,092 bytes, 971 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5588940` | 1,092 | long | `<node115_movable_amount::state::State<2928>>::movable` |

Builds: `long` is `harness/Cargo.toml`, 16 units.

**What the function does** (0x5588940, 1,092 bytes, state layout with the clearinghouses at +0x1330), read from the node code:

- Arguments: state, account, token, source (tag, DEX), target (tag, DEX). Result: an amount. Callers: 0x55806e0 (RE-007-node115-collateral-move) and 0x55e4ad0.
- Target is a DEX: its clearinghouse (stride 0x510) limits the amount if the word at +0x378 is not `i64::MIN`. The limit is the word at +0x488 (a value above `i64::MAX` panics, `qtys/mod.rs:847:1`) minus the word at +0x4a8, and at least 0. An overflow of the subtraction is reported to 0x4524e40 (`impl_ntl.rs:70:1`) and saturates.
- Source is a DEX: the token at +0x58 of its clearinghouse must be the given one; else the error 0x17d "token mismatch" is built and dropped and the result is 0. The amount is 0x447c3b0(clearinghouse, account, 4, byte at +0x509), at least 0.
- Source is spot: the account's row in the map at +0x3f0 (0x4716cc0), else a default row; the token's balance in the L1 map at the start of the row (ring search 0x45584b0, tree search inlined), else 0. The amount is (first word - second word) / 100; a second word above the first one is reported (`impl_wei.rs:6:1`) and gives 0.
- The result is the smaller one of limit and amount.

`src/node115-modify-window-admission/amount.rs` described the same selection before; this packet adds a body that is equal to the node's.

**What the code showed about the source** (inferred):

- Both places are turned into `Option<usize>` before the first test: the tag of the source is tested as a bool in two places.
- The lookup in the L1 map takes the key by value and is not optimized by the MIR inliner: the key gets a slot that is written just before the search. With the lookup in place the blocks have another order.
- The signed subtraction is a function of its own (no `#[inline]`); with `#[inline]` two registers are swapped.
- `limit.min(amount)`, not `amount.min(limit)`.

What +0x378, +0x488 and +0x4a8 mean is not known; the names `deployer`, `cap` and `used` are descriptive.

**Stand-ins and build devices**: the harness is that of RE-007-node115-collateral-move with a real body for this function, so it also contains 0x55806e0, which has its own packet. Callees are `#[inline(never)]` and may panic; field names and row types only have the node's offsets, sizes and tags. The clearinghouse lookup is in a crate of its own, because the node drops its error with another copy of the drop glue. `vary` is an extra caller. The feature `short` is meant for the second state layout and is not used here. 16 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 6 different body; 4 equal body; 3 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 469 bytes built, 842 in the node |
| `node115_movable_amount::state::search::<node115_movable_amount::state::Balance>` | `0x45584b0` | alloc collection VecDeque::binary_search_by emitted for L1 map (RE-001-node115-foundation-map-search) | different body: 5 bytes built, 289 in the node |
| `<node115_movable_amount::state::SpotUsers>::get` | `0x4716cc0` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17h5ca06024f73ed (RE-002-node115-indexmap-key-link) | different body: 75 bytes built, 205 in the node |
| `base::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 60 bytes built, 369 in the node |
| `core::ptr::drop_in_place<l1err::L1Error>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 469 bytes built, 842 in the node |
| `lookup::Dex::net_value` | `0x447c3b0` | Risk: user net value reader (RE-007-i3916-risk-relocations-wave2) | different body: 76 bytes built, 610 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/qtys/impl_ntl.rs:70:1`, `l1/src/qtys/impl_wei.rs:6:1`, `l1/src/qtys/mod.rs:847:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-movable-amount/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-movable-amount/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
