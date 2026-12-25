# Spot flows of the direct state layout: close-out of a user (0x2c01570) and charge of a request (0x2bfbe20)

- Component: assets; dependencies: none. Issues: #3908 #3927.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `345ae89ae5`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,651 bytes, 2,380 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2bfbe20` | 1,714 | main | `charge a request to a user's spot balance, direct state layout (0x2bfbe20)` |
| `0x2c01570` | 937 | main | `close out a user's spot balances, direct state layout (0x2c01570)` |

Builds: `main` is `harness/Cargo.toml`, 1 units.

The node has three copies of these functions, one per state layout. The timed and the recording copies are rebuilt in
[RE-004-node115-spot-closeout](../RE-004-node115-spot-closeout/README.md) (`0x54ef2c0`, `0x54ef7b0`) and
[RE-004-node115-spot-claim-and-moves](../RE-004-node115-spot-claim-and-moves/README.md) (`0x54e3f00`, `0x54e3740`); `harness/l1`, `harness/base`, `harness/moves` and
`harness/names` are adapted from those packets. This packet adds the copies for the direct layout.

**Observed in the node.** The direct layout has the offsets of the timed copy (ledger `+0x80`, user totals `+0x968`, prices `+0x3ad8`). The difference in both functions is the
same: where the other copies add an amount to the user's totals inline, the direct copies call `0x2a8a8e0(state, user, amount, 1, 0)`, that is `Some(0)` for the optional net amount
(packet RE-004-i3908-b6-user-totals rebuilds that function). The amount is passed before the division by 10,000, which the callee does.

- `0x2c01570` (937 bytes, `l1::removal::close_direct`): removes the user's row from the map at `+0x5d0` and, for every token of it, reads the price, calls the balance change `0x3bfa910`,
  values the amount (token 0: a hundredth; other tokens but 1 and `HYPE` capped at 10^16) and adds the value to the user's totals. Callers include `0x2bfbe20` and `0x2c00e90`.
- `0x2bfbe20` (1,714 bytes, `moves::charge_direct`): takes a token amount from the payer's spot balance or returns the error 0x105 with the token's name, subtracts its value from the payer's
  totals, adds the amount to the map at `+0x5b0`; if asked, clears the payer's flag at row `+0x3e` and closes the user out; if asked, sets the user's flag. Callers: `0x2bfdfc7`, `0x2bff942`.

**Inferred.** All names; that the two addresses of `0x2bfbe20` are passed by value (with references the build copies the payer's address once more).

**Build devices.** Library `l1` with 4 codegen units, library `moves` with 2; the functions of the other two layouts stay in the harness as further users of the helpers, and so do
`accrue_more`, `get`, `contains`, `entry`, `sent` and the `anchor` functions. The token name comes from a crate of its own. Callees are stand-ins that say nothing about their bodies.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 32 referenced symbols: 18 different body; 8 equal body; 2 same length; 2 static or table; 2 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<[u8; 20], hl_re004_moves_l1::rows::Row>>::hash::<[u8; 20]>` | `0x2b6e540` | indexmap (2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h01cd9dd91fb5 (RE-002-node115-indexmap-hash-calls-link) | different body: 403 bytes built, 363 in the node |
| `<hashbrown::raw::RawTable<usize>>::find::<indexmap::map::core::equivalent<[u8; 20], hl_re0` | `0x26fe6d0` | hashbrown (0.15.2) _ZN9hashbrown3raw21RawTable$LT$T$C$A$GT$4find17h5e730e342dca3 (RE-002-node115-hashbrown-raw-link) | same length, 51 fixed bytes differ |
| `core::ptr::drop_in_place::<hl_re004_moves_l1::err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 1035 bytes built, 842 in the node |
| `<base::L1Map<l1::ledger::User, base::L1Map<usize, u64>>>::remove` | `0x2dcbc10` | foundation remove (RE-001-node115-foundation-map-demotion) | different body: 4301 bytes built, 934 in the node |
| `<l1::totals::State>::accrue` | `0x2a8a8e0` | volume::accrue (RE-004 i3908-b6 reconstruction; lead l1/src/qtys/impl_ntl.rs) (RE-004-i3908-b6-user-totals) | different body: 389 bytes built, 393 in the node |
| `<hl_re004_moves_l1::state::TotalsMap>::entry` | `0x2dbaf90` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 176 bytes built, 995 in the node |
| `<hl_re004_moves_l1::state::TotalsEntry>::or_default` | `0x24247b0` | foundation _ZN17foundation_l1_map18Entry$LT$K$C$V$GT$10or_default17h0d1f1420ff9a (RE-001-node115-l1map-dispatch-references) | different body: 69 bytes built, 206 in the node |
| `<hl_re004_moves_l1::state::SpotMeta>::quote_per_unit` | `0x3c49360` | assets SpotMeta::usdc_wei_per_base_sz (RE-004-node115-stream-e1-orderbook-assets (RE-001-node115-first-party-wave7-consolidation) | different body: 75 bytes built, 211 in the node |
| `<indexmap::map::core::entry::Entry<[u8; 20], hl_re004_moves_l1::rows::Row>>::or_default` | `0x26f6bd0` | <indexmap::map::core::entry::Entry<[u8; 20], base::Fours>>::or_default [stand-in (RE-002-node115-indexmap-user-default) | different body: 363 bytes built, 1054 in the node |
| `<alloc::collections::btree::map::IntoIter<usize, u64>>::dying_next` | `0x24465c0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 766 fixed bytes differ |
| `l1::ledger::amount_ntl` | `0x434f790` | ClaimRewards wide spot account value conversion (RE-010-node115-claim-settlement) | different body: 54 bytes built, 369 in the node |
| `l1::ledger::record` | `0x3bfa910` | spot balance apply-delta: IndexMap<Address, Balances>::entry(user).or_default(), (RE-004-node115-spot-balance-apply-delta) | different body: 35 bytes built, 761 in the node |
| `l1::ledger::token_px` | `0x3bf61d0` | Spot clearinghouse direct or two-leg price selection (RE-007-risk-spotprice-115) | different body: 26 bytes built, 836 in the node |
| `hl_re004_moves_l1::qtys::quantity_alert` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 60 bytes built, 369 in the node |
| `hl_re004_moves_l1::moves::close_a` | `0x2c01570` | nothing | different body: 49 bytes built, 937 in the node |
| `hl_re004_moves_l1::state::amount_ntl` | `0x434f790` | ClaimRewards wide spot account value conversion (RE-010-node115-claim-settlement) | different body: 92 bytes built, 369 in the node |
| `hl_re004_moves_l1::state::token_name` | `0x421b2e0` | nothing | different body: 142 bytes built, 331 in the node |
| `hl_re004_moves_l1::state::record` | `0x3bfa910` | spot balance apply-delta: IndexMap<Address, Balances>::entry(user).or_default(), (RE-004-node115-spot-balance-apply-delta) | different body: 74 bytes built, 761 in the node |
| `hl_re004_moves_l1::state::token_px` | `0x3bf61d0` | Spot clearinghouse direct or two-leg price selection (RE-007-risk-spotprice-115) | different body: 71 bytes built, 836 in the node |
| `hl_re004_moves_l1::state::can_spend` | `0x3bf4b00` | SpotClearinghouse hold reservation (raise hold_wei while hold+wei fits total_wei (RE-007-node115-risk-spot-hold-reserve) | different body: 73 bytes built, 293 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/qtys/mod.rs:835:1`, `l1/src/qtys/mod.rs:847:1`, `l1/src/spot_meta.rs:119:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-direct-spot-flows/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-direct-spot-flows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
