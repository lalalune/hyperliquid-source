# Release of a user's pending spot balances, two copies

- Component: assets; dependencies: none. Issues: #3908.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a2b5583a3a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,520 bytes, 2,324 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x54ef2c0` | 1,260 | main | `l1::release::release_short` |
| `0x54ef7b0` | 1,260 | main | `l1::release::release_long` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

**What the function does** (offsets from the code; 0x54ef2c0 works on the shorter state layout, 0x54ef7b0 on the longer one). `fn(state, user)`, the 20-byte user address is
passed by reference to the caller's copy.

1. `pending.remove(user)` in the ring-or-tree map at state +0x5d0 (0x4ddf7e0), the amounts that 0x3bfac10 set aside for a user without an account. The balances themselves are at state +0x3f0. Nothing there: return.
2. A lazily computed text is evaluated once (the `Once` cell in `.data`, `once.rs:219:20`) and its value is not used.
3. For every `(token, amount)` row of the removed map, in order:
   * the token's price from the books at +0x3ad8 (long layout +0x4648), 0x3bf61d0;
   * a credit of the amount to the user's balance (0x3bfa910, debit flag 0) with that price;
   * the row's value: token 0 counts `amount / 100`; other tokens need a price (else 0) and are converted by 0x434f790 (else 0); all but token 1 and the token
     named `HYPE` are capped at 10,000,000,000,000,000. The token row is unwrapped at `l1/src/spot_meta.rs:119:33`;
   * `value / 10,000` is added to the user's total, field +0x10 of the row in the index map at +0x968 (long layout +0x14d8), which is created if it is missing. An overflow is reported (0x4524e40, `l1/src/qtys/impl_ntl.rs:683:1`) and clamped.

The copy for the short layout has five call sites, in 0x54e1a00, 0x54e3f00, 0x54ee070 (a deposit credit) and 0x54f1270 (two).

**Observed**: offsets, constants, the name `HYPE`, panic and report locations, call targets, order of steps. **Inferred**: all names, and that the function releases pending amounts. A deposit credit (0x54ee070) sets the
account's mark and then calls 0x54ef2c0. `src/node115-assets/src/spot_transfer_credit.rs` models 0x3bfac10 as `try_escrow_pending` and a third copy of this function, 0x2c01570, as
`release_pending_balances`.

**What closed the open difference.** [RE-004-i3908-p02v-assets-near-miss-extents](../RE-004-i3908-p02v-assets-near-miss-extents/README.md) had both functions at full length with 12 differing
bytes, where the removed map becomes an iterator: the node selects the tree's length before it sets the flag of the tree's first edge (`cmove rsi, rcx; setne al`).
That order needs two things in the source of the conversion: it takes its argument over into a local variable (`let map = map; match map { .. }`), and LLVM, not rustc, inlines it, so that it has been
optimized as a function of its own. 27 functions of the node contain this
exact sequence: 0x4205f50 (matched in RE-007-risk-holdings-115), these two, and 24 that were open on 2026-12-25, for example 0x2c52480, 0x55c2510 and 0x55c2db0.

**Build devices**: a size test in the conversion that vanishes once the types are known keeps rustc's MIR inliner away from it; the model is a library crate with four codegen units; token
lookup and quantity sum have modules of their own; `#[inline(never)]` on the compared functions and on the callees that the node calls out of line, whose bodies are stand-ins; `totals.rs` holds
further users of the map functions. One state type holds the fields of both layouts. The harness is a shortened, self-contained version of the earlier packet's harness (MIT, this repository).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 7 different body; 6 equal body; 2 same length; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<l1::ledger::User, l1::totals::Row>>::hash::<l1::ledger::User>` | `0x4ef4560` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h7e1814 (RE-002-node115-indexmap-hash-calls-link) | different body: 388 bytes built, 363 in the node |
| `<hashbrown::raw::RawTable<usize>>::find::<indexmap::map::core::equivalent<l1::ledger::User` | `0x4eff000` | hashbrown (0.12.3,0.15.2,0.17.2) _ZN9hashbrown3raw21RawTable$LT$T$C$A$GT$4find17 (RE-002-node115-indexmap-raw-groups-link) | same length, 64 fixed bytes differ |
| `<base::L1Map<l1::ledger::User, base::L1Map<usize, u64>>>::remove` | `0x4ddf7e0` | foundation L1Map::remove, 56-byte row whose value is an L1Map with 112-byte rows (RE-001-i3906-foundation-relocations-wave4) | different body: 4301 bytes built, 579 in the node |
| `<indexmap::map::core::entry::Entry<l1::ledger::User, l1::totals::Row>>::or_default` | `0x582c250` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h3 (RE-002-node115-indexmap-wave21-default-link) | different body: 784 bytes built, 164 in the node |
| `<alloc::collections::btree::map::IntoIter<usize, u64>>::dying_next` | `0x51db960` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 766 fixed bytes differ |
| `l1::qtys::quantity_alert` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 60 bytes built, 369 in the node |
| `l1::ledger::amount_ntl` | `0x434f790` | ClaimRewards wide spot account value conversion (RE-010-node115-claim-settlement) | different body: 54 bytes built, 369 in the node |
| `l1::ledger::record` | `0x3bfa910` | spot balance apply-delta: IndexMap<Address, Balances>::entry(user).or_default(), (RE-004-node115-spot-balance-apply-delta) | different body: 35 bytes built, 761 in the node |
| `l1::ledger::token_px` | `0x3bf61d0` | Spot clearinghouse direct or two-leg price selection (RE-007-risk-spotprice-115) | different body: 26 bytes built, 836 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/impl_ntl.rs:683:1`, `l1/src/qtys/mod.rs:847:1`, `l1/src/spot_meta.rs:119:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-spot-closeout/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-spot-closeout/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
