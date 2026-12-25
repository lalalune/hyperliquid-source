# Account mode wrappers of withdraw3 and vaultTransfer (0x558e030 0x558f390 0x5590bb0 0x55931c0)

- Component: dex-registry; dependencies: none. Issues: #3920.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `eccae2e033`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (6,428 bytes, 6,005 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x558e030` | 1,607 | long | `<wrap_state::State>::with_asset_nrl::<<wrap_state::State>::withdraw::{closure#0}>` |
| `0x558f390` | 1,607 | long | `<wrap_state::State>::with_asset_nrl::<<wrap_state::State>::vault_transfer::{closure#0}>` |
| `0x5590bb0` | 1,607 | short | `<wrap_state::State>::with_asset_nrl::<<wrap_state::State>::withdraw::{closure#0}>` |
| `0x55931c0` | 1,607 | short | `<wrap_state::State>::with_asset_nrl::<<wrap_state::State>::vault_transfer::{closure#0}>` |

Builds: `long` is `harness/Cargo.toml`, 16 units; `short` is `harness/Cargo.toml`, 16 units.

**What the functions do**, read from the node code (1,607 bytes each, two actions times two state layouts; the perp DEX list lies at +0x1330 or +0x7c0):

- Arguments: result pointer, state, account, asset (tag, DEX or token), kind, and the two captures of the action closure (account and action). Result: the 112-byte error enum, Ok niche 0x1a2.
- The account's mode is the byte at +0x3c of its row (0x4ef4480, else the default row). Mode 4 with the switch at +0x7b8 set, another mode with the switch at +0x7b9 set, and the modes 0 and 1 run the action directly.
- Mode 2 with a DEX, the switch at +0x4e1f (short layout +0x42af) on and a kind above 1: DEX 0 runs the action directly; else 0x55806e0 (short layout 0x5580d10) moves collateral to the DEX, the action runs, and the collateral moves back if the switch is still on. Errors of both moves are dropped. Mode 2 in every other case (no DEX, switch off, or kind 0 or 1) runs the action directly.
- Mode 4 with the switch at +0x7b8 clear and mode 3 with the switch at +0x7b9 clear first pass the two period counters of the account (0x420bdc0, limits at +0x728); if both refuse, the error is 0x186. Then the count of the account and of the exchange go up by one, 0x5588f30 (0x5588d90) prepares, the action runs, and 0x55883a0 (0x5588670) or the collateral move finishes.
- The action is 0x5597a60 (0x558e030), 0x5594f60 (0x558f390), 0x559e320 (0x5590bb0) and 0x55988f0 (0x55931c0).

**What the code showed about the source** (inferred): the source is that of RE-007-i3920-dex-registry-abstraction-wave4 (0x5591630) with another action. One difference was needed: the move back is a method of its own that contains the test of the switch, and the result of the move is a local that is passed by value to an inlined function. rustc then emits no storage markers for the local; the end of its lifetime comes from the inlined method, behind the test of the switch. With markers in the `if` block, register allocation of the whole function differs. Whether the node's source has exactly this helper is not known.

**Stand-ins and build devices**: the maps, the row types, the actions and all callees are stand-ins with the node's sizes, offsets, tags and calling convention; callees are `#[inline(never)]` and may panic. The address of each wrapper is taken so that LLVM keeps its arguments. The clearinghouse lookup is in the crate `s1_deps`, because the node drops its error with another copy of the drop glue; `discard` keeps that copy. The feature `short` selects the second state layout. 16 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 26 referenced symbols: 21 different body; 3 equal body; 2 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<s1_deps::L1Err>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 498 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<s1_deps::L1Err>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 498 bytes built, 842 in the node |
| `wrap_state::vault_transfer` | `0x55988f0` | bound to symbol /^_RNvCs[0-9A-Za-z]+_10wrap_state14vault_transfer(\.llvm\.\d+)?$ (RE-007-node115-abstraction-transfers) | different body: 76 bytes built, 8985 in the node |
| `wrap_state::end_fn` | `0x5588670` | same compiled body as node115-i3920-pdi-refresh-2a88380, but 6 of 9 callee/data  (RE-001-node115-exact-copy-registration) | different body: 71 bytes built, 705 in the node |
| `wrap_state::begin_fn` | `0x5588d90` | TimedExchange::begin_user_abstraction, 406 B) (RE-007-i3920-dex-registry-abstraction-wave2) | different body: 88 bytes built, 406 in the node |
| `wrap_state::transfer` | `0x5580d10` | bound to symbol /^_RNvMs1_NtCs[0-9A-Za-z]+_29node115_account_mode_wrappers5state (RE-007-node115-account-mode-wrappers) | different body: 139 bytes built, 2761 in the node |
| `wrap_state::withdraw` | `0x559e320` | same compiled body as node115-i3925-wd-2c3edb0, but 2 of 18 callee/data referent (RE-011-i3917-bridge-relocations-final) | different body: 76 bytes built, 1498 in the node |
| `wrap_state::vault_transfer` | `0x5594f60` | bound to symbol /^_RNvCs[0-9A-Za-z]+_10wrap_state14vault_transfer(\.llvm\.\d+)?$ (RE-007-node115-abstraction-transfers) | different body: 76 bytes built, 8961 in the node |
| `wrap_state::end_fn` | `0x55883a0` | same compiled body as node115-i3920-pdi-refresh-2a88380, but 6 of 9 callee/data  (RE-001-node115-exact-copy-registration) | different body: 71 bytes built, 705 in the node |
| `wrap_state::begin_fn` | `0x5588f30` | RecordingExchange::begin_user_abstraction, 406 B) (RE-007-i3920-dex-registry-abstraction-wave2) | different body: 88 bytes built, 406 in the node |
| `wrap_state::transfer` | `0x55806e0` | <node115_collateral_move::state::State<2928>>::transfer [probe names] (RE-007-node115-collateral-move) | different body: 139 bytes built, 1575 in the node |
| `wrap_state::withdraw` | `0x5597a60` | withdraw3 handler, second state layout (DEX list at +0x1330, Bridge2 at +0x1710) (RE-001-i3925-vaults-withdraw3) | different body: 76 bytes built, 1498 in the node |
| `<wrap_state::UserStatesMap>::get` | `0x4ef4480` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17hfeeacfac476e3 (RE-002-node115-indexmap-key-link) | different body: 75 bytes built, 213 in the node |
| `<wrap_state::UserStatesMap>::get` | `0x4ef4480` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17hfeeacfac476e3 (RE-002-node115-indexmap-key-link) | different body: 75 bytes built, 213 in the node |
| `<wrap_state::RateLimitersMap>::entry` | `0x4ef46d0` | indexmap (2.7.1) IndexMap<20-byte key, 200-byte V, RandomState>::entry (IndexMap (RE-002-node115-p19-indexmap-entry) | different body: 124 bytes built, 394 in the node |
| `<wrap_state::RateLimitersMap>::entry` | `0x4ef46d0` | indexmap (2.7.1) IndexMap<20-byte key, 200-byte V, RandomState>::entry (IndexMap (RE-002-node115-p19-indexmap-entry) | different body: 124 bytes built, 394 in the node |
| `<wrap_state::RlEntry>::or_default` | `0x582c0a0` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h0 (RE-002-node115-indexmap-wave21-default-link) | different body: 88 bytes built, 252 in the node |
| `<wrap_state::RlEntry>::or_default` | `0x582c0a0` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h0 (RE-002-node115-indexmap-wave21-default-link) | different body: 88 bytes built, 252 in the node |
| `core::ptr::drop_in_place<s1_deps::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 529 bytes built, 842 in the node |
| `s1_deps::RateLimiter::check` | `0x420bdc0` | foundation base bucket_guard::period_counter::PeriodCounter::record (RE-001-node (RE-001-node115-period-counter-identity) | different body: 81 bytes built, 491 in the node |
| `s1_deps::PerpDexs::get_ref` | `0x446b370` | dex-registry dex_clearinghouses_get_113 (RE-007-node115-dex-registry-logic-byte- (RE-007-i3920-dex-registry-upper-indexers) | different body: 105 bytes built, 113 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-abstraction-transfers/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-abstraction-transfers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
