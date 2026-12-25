# Account preparation around createVault: the two copies with inlined account lookup and rate check

- Component: dex-registry; dependencies: none. Issues: #3920 #3925.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `6799093213`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,144 bytes, 1,959 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x558f9e0` | 1,072 | main-u16 | `Account preparation around createVault with inlined account lookup and rate check, short state (0x558f9e0)` |
| `0x5591200` | 1,072 | main-u16 | `Account preparation around createVault with inlined account lookup and rate check, long state (0x5591200)` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

**What the function does.** `fn(out, state, user, kind, action)`: run an action (here the closure of createVault, 0x559e900 or 0x559ac10, passed by address) with the balances of the
account prepared for its class. The callers are the createVault handlers 0x54a4cb0 and 0x54a45a0 of RE-001-i3925-vaults-create-vault. That packet matches the third copy, 0x2c3c800 (891 bytes), which calls
the account lookup and the rate check; here both are inlined.

1. The account row is looked up by address (map at state +0x968, long layout +0x14d8); without a row, a shared default is used. The class is the byte at +0x3c.
2. Class 4 with bit 0 of state +0x7b8 set, another class with bit 0 of +0x7b9 set, and the classes 0, 1 and 2 otherwise: the action runs without any preparation. For class 2 the node still loads the
   kind and compares the switch at +0x42af (long +0x4e1f), but both ways lead to the same call.
3. Otherwise two period counters of the user (map at +0x9b0) are recorded with the periods and limits at +0x728 to +0x740. If neither admits the action: error 0x186, and the action is dropped.
4. If one does, the counters at user +0x30 and state +0xaa8 grow by one (saturating). The first clearinghouse must exist (`unwrap` of error 0x156, `clearinghouses.rs:11:29`); its word at +0x58 is the token.
5. Balances are prepared (0x5588d90), the action runs, then class 4 gets a refresh (0x5588670) and the others a transfer back to spot (0x5580d10), whose error is dropped. The result of the action is returned.

**Observed**: offsets, constants, order of the calls, call targets, panic locations. **Inferred**: all names; the class and period semantics are those of RE-001-i3925-vaults-create-vault and
RE-010-i3924-cdeposit-rate-gate, from which the source here is derived.

**What the source shape shows.**
- One generic function with the action as a type parameter: the closure is passed on by address without a copy, so its body only reads its captures.
- The function does not return its result pointer in rax: it is private to its codegen unit and only called directly.
- The error of step 4 is dropped with another copy of the drop glue (0x44e0810) than the error of step 5 (0x5630000). So the lookup comes from another crate.

**Stand-ins**: the maps, the balance functions and the body of the action keep only their call shapes. **Build devices**: `#[inline(never)]` on the function and the stand-ins, `#[inline(always)]` on its
steps, a crate for the lookup with a second user of its drop glue, a caller with varied arguments (`vary`). Equal at 4, 8 and 16 codegen units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 14 different body; 4 equal body; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 460 bytes built, 842 in the node |
| `node115_account_mode_wrappers::wrap::one::<0>::{closure#0}` | `0x559e900` | nothing | different body: 3321 bytes built, 5747 in the node |
| `node115_account_mode_wrappers::wrap::one::<2928>::{closure#0}` | `0x559ac10` | nothing | different body: 3321 bytes built, 5712 in the node |
| `<node115_account_mode_wrappers::state::Accounts>::get` | `0x4ef4480` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17hfeeacfac476e3 (RE-002-node115-indexmap-key-link) | different body: 30 bytes built, 213 in the node |
| `<node115_account_mode_wrappers::state::Entry>::or_default` | `0x582c0a0` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h0 (RE-002-node115-indexmap-wave21-default-link) | different body: 81 bytes built, 252 in the node |
| `<node115_account_mode_wrappers::state::State<0>>::update` | `0x5580d10` | nothing | different body: 59 bytes built, 2761 in the node |
| `<node115_account_mode_wrappers::state::State<0>>::prepare` | `0x5588d90` | nothing | different body: 45 bytes built, 406 in the node |
| `<node115_account_mode_wrappers::state::State<0>>::refresh` | `0x5588670` | same compiled body as node115-i3920-pdi-refresh-2a88380, but 6 of 9 callee/data  (RE-001-node115-exact-copy-registration) | different body: 31 bytes built, 705 in the node |
| `<node115_account_mode_wrappers::state::State<2928>>::update` | `0x55806e0` | nothing | different body: 59 bytes built, 1575 in the node |
| `<node115_account_mode_wrappers::state::State<2928>>::prepare` | `0x5588f30` | nothing | different body: 45 bytes built, 406 in the node |
| `<node115_account_mode_wrappers::state::State<2928>>::refresh` | `0x55883a0` | same compiled body as node115-i3920-pdi-refresh-2a88380, but 6 of 9 callee/data  (RE-001-node115-exact-copy-registration) | different body: 31 bytes built, 705 in the node |
| `<node115_account_mode_wrappers::state::Counters>::entry` | `0x4ef46d0` | indexmap (2.7.1) IndexMap<20-byte key, 200-byte V, RandomState>::entry (IndexMap (RE-002-node115-p19-indexmap-entry) | different body: 114 bytes built, 394 in the node |
| `base::PeriodCounter::record` | `0x420bdc0` | foundation base bucket_guard::period_counter::PeriodCounter::record (RE-001-node (RE-001-node115-period-counter-identity) | different body: 36 bytes built, 491 in the node |
| `core::ptr::drop_in_place<l1err::L1Error>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 460 bytes built, 842 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-account-mode-wrappers/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-account-mode-wrappers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
