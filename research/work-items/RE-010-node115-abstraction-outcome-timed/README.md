# The account wrapper of an outcome split for the two other state layouts (0x558d4c0, 0x5592650)

- Component: dex-registry; dependencies: none. Issues: #3920, #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1986ab2230`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (5,834 bytes, 5,549 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x558d4c0` | 2,917 | main-u16 | `with_abstraction for an outcome split, rate check inlined, compact state layout: account class with a shared default, flag gates, two-period limit, DE` |
| `0x5592650` | 2,917 | main-u16 | `with_abstraction for an outcome split, rate check inlined, extended state layout: account class with a shared default, flag gates, two-period limit, D` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

Both functions are the wrapper of packet RE-010-node115-abstraction-outcome (0x2c39080) with more code inlined. They are two instances of one source: in the state of 0x5592650 every field used from +0x7c0 on lies 0xb70 bytes higher than in that of 0x558d4c0, the fields up to +0x7b9 lie at the same offsets (table of DEX states at +0x1330 instead of +0x7c0, accounts at +0x14d8 instead of +0x968, switch at +0x4e1f instead of +0x42af).

What the node code shows beyond 0x2c39080:

1. The account row comes from a lookup in the map at +0x968; a missing row is replaced by a shared static that is initialised on first use. The class byte is at +0x3c.
2. The rate check is inlined: entry of the user in the map at +0x9b0, then two calls of 0x420bdc0 on the counters at +0 and +0x18 of the entry with the 12-byte time at +0x60 of the state and the limits at +0x728 to +0x740. Both are always called. If neither admits the action, the result is error tag 0x186. Otherwise the counters at +0x30 of the entry and +0xaa8 of the state are incremented, saturating.
3. The rest (depth counter, request, plan, settlement, moves of the collateral) is the same as in 0x2c39080.

Inferred: all names, the reading of the two layouts as two instances of a generic state, and the owner (dex-registry, as in the work list; the callers were not examined here).

What decided the match: the source of 0x2c39080 with (a) a user type of its own instead of a bare array, since the compiler otherwise shares one copy between two uses, and (b) the place of the asset computed by a function that the MIR inliner leaves alone. When it is inlined early, the compiler threads its branch through the choice of the collateral token.

Build devices: 16 codegen units, modules with weight, `#[inline(never)]` stand-ins for the callees (only their signatures are modelled), size checks that fold away in `place_of` (the `pad!` macro) so that only LLVM inlines it, a const parameter for the space between the two layouts, extra calls with varied arguments. The base of the harness is the account-mode harness of RE-007-node115-account-mode-index-wrappers of another lane (not on main). Compiled, never run.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 17 different body; 5 equal body; 2 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 469 bytes built, 842 in the node |
| `split_state::outcome::apply::<0>` | `0x555ad20` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_11split_state7outcome5applyKj0_EB4_(\.ll (RE-010-node115-abstraction-outcome-timed) | different body: 69 bytes built, 4541 in the node |
| `split_state::outcome::apply::<2928>` | `0x555bee0` | bound to symbol /^_RINvNtCs[0-9A-Za-z]+_11split_state7outcome5applyKjb70_EB4_(\. (RE-010-node115-abstraction-outcome-timed) | different body: 69 bytes built, 4541 in the node |
| `<split_state::state::Accounts>::get` | `0x4ef4480` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17hfeeacfac476e3 (RE-002-node115-indexmap-key-link) | different body: 30 bytes built, 213 in the node |
| `<split_state::state::Entry>::or_default` | `0x582c0a0` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h0 (RE-002-node115-indexmap-wave21-default-link) | different body: 81 bytes built, 252 in the node |
| `<split_state::state::State<0>>::update` | `0x5580d10` | bound to symbol /^_RNvMs1_NtCs[0-9A-Za-z]+_29node115_account_mode_wrappers5state (RE-007-node115-account-mode-wrappers) | different body: 131 bytes built, 2761 in the node |
| `<split_state::state::State<0>>::prepare` | `0x5588d90` | TimedExchange::begin_user_abstraction, 406 B) (RE-007-i3920-dex-registry-abstraction-wave2) | different body: 88 bytes built, 406 in the node |
| `<split_state::state::State<0>>::refresh` | `0x5588670` | same compiled body as node115-i3920-pdi-refresh-2a88380, but 6 of 9 callee/data  (RE-001-node115-exact-copy-registration) | different body: 71 bytes built, 705 in the node |
| `<split_state::state::State<2928>>::update` | `0x55806e0` | <node115_collateral_move::state::State<2928>>::transfer [probe names] (RE-007-node115-collateral-move) | different body: 131 bytes built, 1575 in the node |
| `<split_state::state::State<2928>>::prepare` | `0x5588f30` | RecordingExchange::begin_user_abstraction, 406 B) (RE-007-i3920-dex-registry-abstraction-wave2) | different body: 88 bytes built, 406 in the node |
| `<split_state::state::State<2928>>::refresh` | `0x55883a0` | same compiled body as node115-i3920-pdi-refresh-2a88380, but 6 of 9 callee/data  (RE-001-node115-exact-copy-registration) | different body: 71 bytes built, 705 in the node |
| `<split_state::state::Counters>::entry` | `0x4ef46d0` | indexmap (2.7.1) IndexMap<20-byte key, 200-byte V, RandomState>::entry (IndexMap (RE-002-node115-p19-indexmap-entry) | different body: 111 bytes built, 394 in the node |
| `base::PeriodCounter::record` | `0x420bdc0` | foundation base bucket_guard::period_counter::PeriodCounter::record (RE-001-node (RE-001-node115-period-counter-identity) | different body: 81 bytes built, 491 in the node |
| `base::Outcomes::split_plan` | `0x3c025e0` | Registry::split_plan: plan that splits an amount into both sides of an outcome ( (RE-007-i3916-risk-relocations-wave2) | different body: 75 bytes built, 498 in the node |
| `base::Outcomes::request` | `0x3c00da0` | bound to symbol /^_RNvMs2_Cs[0-9A-Za-z]+_7base_l1NtB5_8Outcomes7request(\.llvm\. (RE-010-node115-abstraction-outcome) | different body: 79 bytes built, 996 in the node |
| `core::ptr::drop_in_place<l1err::L1Error>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 469 bytes built, 842 in the node |
| `lookup::at` | `0x446b370` | dex-registry dex_clearinghouses_get_113 (RE-007-node115-dex-registry-logic-byte- (RE-007-i3920-dex-registry-upper-indexers) | different body: 105 bytes built, 113 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-abstraction-outcome-timed/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-abstraction-outcome-timed/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
