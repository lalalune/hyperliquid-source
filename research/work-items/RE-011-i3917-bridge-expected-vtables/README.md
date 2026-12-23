# RE-011 #3917: 58 `dyn serde::de::Expected` vtables of bridge visitor types, compared with compiled ones

- Component: `bridge`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and body compared below. Inference for the type names, which
  come from the `expecting` texts. Registers 58 `.data.rel.ro` data windows (1,856 bytes). No code window and no gate change.

## Method

[vtables.py](vtables.py) is the script of [RE-009-node115-abci-expected-vtables](../RE-009-node115-abci-expected-vtables/README.md)
(itself from the orderbook packet) with these changes:

- the rebuilt side reads the `Expected::fmt` slots of the [crate](crate/src/main.rs), which declares one unit visitor per
  bridge `expecting` text;
- a node vtable is kept only when its slot function is the start of a registered `bridge` code window without a
  dependency tag (`slot_owners()`); the run reports how many text matches this skips (none);
- windows are registered under `bridge` in `research/data-windows/fp-bridge-expected-vtables.json`.

A node vtable pairs with a rebuilt one only when the 32 bytes are equal, the slot bodies have the same length and the same
rip-relative fields, their bytes are equal outside those fields, and the text each body loads (length in `edx`) is the same.
No node vtable pairs with two rebuilt ones.

The 13 texts are those that the slot functions of all `[0, 0, 1, fn]` vtables with an untagged bridge slot load, except
`struct VoteEthDepositAction`: `type-owners.tsv` gives that type to action-wire (payload part), so its three vtables are
left out here (their slot functions are registered under bridge; see the note in the bridge lead notes).

## Result: 58 vtables equal

[offline.log](offline.log) lists every pair. By `expecting` text:

| Text | Vtables |
| --- | ---: |
| `struct EthEventId` | 8 |
| `struct Bridge2` | 5 |
| `struct PendingWithdrawals` | 5 |
| `struct FinishedDeposit` | 5 |
| `struct DepositVoteStats` | 5 |
| `struct UserAndUsd` | 5 |
| `struct TotalWithdrawal` | 5 |
| `struct DestinationAndUsd` | 5 |
| `struct BridgeValidatorSet` | 3 |
| `tuple struct DestinationChainId` | 3 |
| `tuple struct BridgeEpoch` | 3 |
| `tuple struct BridgeValidator` | 3 |
| `enum EventType` | 3 |

For every one: the 32 node bytes equal the rebuilt vtable (null drop, size 0, align 1, zero word at offset 24); the only
dynamic relocation in both extents is `R_X86_64_RELATIVE` at offset 24; its node addend is a 25-byte `expecting` body equal
to the rebuilt one outside its rip-relative string displacement (offsets 14..17), loading the same text.

The 58 vtables point to 39 distinct slot functions, each the start of a registered untagged `bridge` code window, so the
vtables take the `bridge` owner of their slots. The slot bodies are counted under those code windows, not here. No
registered data window overlaps the 58 extents (`overlaps.py` checks data windows).
The earlier packet `RE-001-i11363-w11n31-bridge-visitor-vtables` studied this vtable family without registering data windows.

## Build

rustc 1.95.0, `serde_core` 1.0.229 (locked, [Cargo.lock](crate/Cargo.lock) copied from the abci packet),
`opt-level = 3`, 16 codegen units, `lto = "thin"`. [crate/.cargo/config.toml](crate/.cargo/config.toml) selects v0 symbol
mangling, so that the slot symbols name their visitor type; mangling does not change the code or data bytes compared
here. [rebuild.log](rebuild.log): a second build from the crate directory gives a byte-identical ours.elf.

## Limits

Only `dyn Expected` vtables with one method and a null drop are covered. Other bridge single-method vtables, if any, are
not compared here.

## Reproduce

```sh
python3 research/work-items/RE-011-i3917-bridge-expected-vtables/vtables.py
python3 tools/run_tests.py --only tests/test_bridge_expected_vtables_115.py
(cd research/work-items/RE-011-i3917-bridge-expected-vtables/crate && cargo +1.95.0 build --release --offline --locked)
```
