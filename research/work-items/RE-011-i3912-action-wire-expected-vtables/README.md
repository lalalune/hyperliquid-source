# RE-011 #3912: 39 `dyn serde::de::Expected` vtables of action-wire visitor types, compared with compiled ones

- Component: `action-wire`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and body compared below. Inference for the type names, which
  come from the `expecting` texts. Registers 39 `.data.rel.ro` data windows (1,248 bytes) in
  `research/data-windows/fp-action-wire-expected-vtables.json`. No code window and no gate change. Run on main 78a351584d.

## Method

[vtables.py](vtables.py) is the script of [RE-011-i3917-bridge-expected-vtables](../RE-011-i3917-bridge-expected-vtables/README.md)
with these changes:

- the rebuilt side reads the `Expected::fmt` slots of the [crate](crate/src/main.rs), which declares one unit visitor per
  `expecting` text (119 texts);
- a node vtable is kept only when its slot function is the start of a registered `action-wire` code window without a
  dependency tag (`slot_owners()`); the run reports how many text matches this skips (none);
- `registered_elsewhere()` reads every file that `research/byte-windows.json` and `research/data-windows.json` list (the
  registries and all their shards, code and data windows), the same set `overlaps.py` checks. The bridge version read
  only `research/data-windows/*.json` and missed windows held in work-item `candidates.json` registries;
- labels quote the `expecting` text instead of a type name.

The 119 texts are those that the slot functions of the `[0, 0, 1, fn]` vtables with an untagged action-wire slot load and
that no other window held at the time of the survey (the survey used the bridge loader, so most of them turned out to be
registered already), except `struct variant GossipPriorityGasAuctionChange::EnableAndRestart`:
`RE-001-node115-function-owners/type-owners.tsv` gives `GossipPriorityGasAuctionChange` to transport (reviewed), so its one
vtable is left out here. Every other type the texts name is `component:action-wire` in that table.

A node vtable pairs with a rebuilt one only when the 32 bytes are equal, the slot bodies have the same length and the same
rip-relative fields, their bytes are equal outside those fields, and the text each body loads (length in `edx`) is the same.
No node vtable pairs with two rebuilt ones.

## Result: 520 vtables equal, 481 already registered, 39 registered here

[offline.log](offline.log) lists every pair. 520 node vtables pair with a rebuilt one. 481 of them were registered first by
other packets, so `registered_elsewhere()` leaves them out and the log names each (`already registered`):

| Registered in | Component (tag) | Vtables |
| --- | --- | ---: |
| `research/work-items/RE-005-node115-m-action-wire-b/candidates.json` | action-wire | 381 |
| `research/data-windows/dep-vendored-crates-foundation-vaults-relro.json` | foundation (vendored-crates) | 57 |
| `research/data-windows/i11363-data-objects-harnesses-w1.json` | foundation (vendored-crates) | 14 |
| `research/work-items/RE-001-node115-m-vaults-b/candidates.json` | vaults | 8 |
| `research/data-windows.json` | abci | 6 |
| `research/data-windows/node115-data-object-windows.json` | foundation (vendored-crates) | 6 |
| `research/data-windows/dep-vendored-crates-action-wire-vaults-relro.json` | action-wire (vendored-crates) | 5 |
| `research/data-windows/fp-action-wire-vaults-relro.json` | action-wire | 2 |
| `research/data-windows/i11363-data-objects-harnesses-w1.json` | action-wire (vendored-crates) | 1 |
| `research/data-windows/foundation-single-slot-vtables.json` | action-wire | 1 |

The 39 registered here, by text:

| Text | Vtables |
| --- | ---: |
| `enum ValidatorL1VoteAction` | 3 |
| `enum VoteGlobalAction` | 3 |
| `struct CreateVaultAction` | 3 |
| `struct OrderAction` | 2 |
| `struct variant CValidatorAction::Register` | 2 |
| `struct BoleAction` | 1 |
| `struct EvmRawTxAction` | 1 |
| `struct NetChildVaultPositionsAction` | 1 |
| `struct SendToEvmWithDataAction` | 1 |
| `struct SettleQuestionArgs` | 1 |
| `struct SignValidatorSetUpdateAction` | 1 |
| `struct VoteEthFinalizedValidatorSetUpdateAction` | 1 |
| `struct variant CValidatorAction::ChangeProfile` | 1 |
| `struct variant OutcomeDeployOperation::ChangeOutcomeDescription` | 1 |
| `struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome` | 1 |
| `struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcomeFromTemplate` | 1 |
| `struct variant SetBole::BackstopLiquidatorTokenParams` | 1 |
| `struct variant SetBole::TestnetAction` | 1 |
| `struct variant SetGossipPriority::Params` | 1 |
| `struct variant SetUsdcEvmContract::Link` | 1 |
| `struct variant VoteGlobalAction::CValidator` | 1 |
| `struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays` | 1 |
| `struct variant VoteGlobalAction::ModifyCStakingPeriods` | 1 |
| `struct variant VoteGlobalAction::ModifyReferrer` | 1 |
| `struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration` | 1 |
| `struct variant VoteGlobalAction::SetPerpDexDailyPxRange` | 1 |
| `struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions` | 1 |
| `struct variant VoteGlobalAction::SetPerpDexOpenInterestCap` | 1 |
| `struct variant VoteGlobalAction::UnjailSigner` | 1 |
| `tuple variant VoteGlobalAction::DisableCValidator` | 1 |
| `tuple variant VoteGlobalAction::DisableNodeIp` | 1 |

For every one: the 32 node bytes equal the rebuilt vtable (null drop, size 0, align 1, zero word at offset 24); the only
dynamic relocation in both extents is `R_X86_64_RELATIVE` at offset 24; its node addend is a 25-byte `expecting` body equal
to the rebuilt one outside its rip-relative string displacement (offsets 14..17), loading the same text.

The 39 vtables point to 39 distinct slot functions, each the start of a registered untagged `action-wire` code window, so
the vtables take the `action-wire` owner of their slots. The slot bodies are counted under those code windows, not here.
`overlaps.py` prints nothing with this shard added.

Owner note (not changed here): 91 of the 481 earlier windows carry `foundation` with tag `vendored-crates` (77),
`vaults` (8) or `abci` (6), although their slot functions are untagged `action-wire` windows that load action-wire type
names (ids in offline.log). They are candidates for an owner move to action-wire.

## Build

rustc 1.95.0, `serde_core` 1.0.229 (locked, [Cargo.lock](crate/Cargo.lock) copied from the bridge packet),
`opt-level = 3`, 16 codegen units, `lto = "thin"`, v0 symbol mangling ([crate/.cargo/config.toml](crate/.cargo/config.toml)).
[rebuild.log](rebuild.log): a second build from the crate directory gives a byte-identical ours.elf.

## Reproduce

```sh
(cd research/work-items/RE-011-i3912-action-wire-expected-vtables/crate && CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-011-i3912-action-wire-expected-vtables/vtables.py
python3 tools/run_tests.py --only tests/test_action_wire_expected_vtables_115.py
```

The replay check compares the script output with offline.log; it changes when another packet registers one of these extents.

## Limits

Only `dyn Expected` vtables with one method, a null drop and an untagged action-wire slot are covered. Other action-wire
vtables (multi-method, non-zero size, `&str` Expected objects) are not compared here.
