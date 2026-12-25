# RE-001 #3906: 26 `dyn serde::de::Expected` vtables that foundation code references, compared with compiled ones

- Component: `foundation` (issue #3906), data closure. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and slot body compared below. Inference for the owner of each
  vtable, taken from the code window that starts at its slot target. Registers 26 `.data.rel.ro` data windows
  (832 bytes). No code window, denominator or gate change. Partial: the data closure stays open.

## Method

The [foundation data closure](../RE-001-node115-foundation-data-closure/README.md) lists 157 open `.data.rel.ro` targets of
foundation code that look like vtables (zero drop word, relocated word at offset 24) but are not in the foundation vtable
list. [vtables.py](vtables.py) is the script of [RE-009-node115-abci-expected-vtables](../RE-009-node115-abci-expected-vtables/README.md)
with these changes:

- `--write` snapshots those targets into [targets.tsv](targets.tsv) when the slot target is the start of a registered
  code window and no registered data window overlaps the 32 bytes (148 rows); the row keeps that window's id, component
  and dependency tag;
- the rebuilt side is the [crate](crate/src/main.rs): one unit visitor per `expecting` text seen in those slot bodies
  (rustc 1.95.0, serde_core 1.0.229, ThinLTO, 16 codegen units; [rebuild.log](rebuild.log) rebuilds `ours.elf` to the same SHA-256);
- each window takes the component and dependency tag of its slot window, and is registered in
  [foundation-expected-vtables.json](../../data-windows/foundation-expected-vtables.json).

A node vtable pairs with a rebuilt one only when the 32 bytes are equal (`[0, 0, 1, 0]`: null drop, size 0, align 1, zero
word at offset 24), the only dynamic relocation in the extent is `R_X86_64_RELATIVE` at offset 24, the slot body has the same
length and rip-relative fields as the rebuilt `Expected::fmt`, its bytes are equal outside those fields, and it loads the same
text (length in `edx`). No node vtable pairs with two rebuilt ones.

## Result: 26 vtables equal

[offline.log](offline.log) lists every pair. All 26 slot bodies are 25 bytes, masked only at the string displacement
(offsets 14..17). They point to 25 distinct slot functions. By text and owner:

| Text | Owner (slot window) | Vtables |
| --- | --- | ---: |
| `Error` | action-wire (`rust-core`) | 1 |
| `struct EvmUserState` | evm | 2 |
| `struct GasAuction` | exchange | 1 |
| `struct LocusMisc` | exchange | 1 |
| `struct UserTokenLegState` | exchange | 1 |
| `struct UserTokenState` | exchange | 1 |
| `struct AddCrossScaledVlm` | fees | 1 |
| `struct ReferralState` | fees | 1 |
| `struct ScaledAndRawVlm` | fees | 1 |
| `Error` | foundation (`vendored-crates`) | 1 |
| `struct ErrDurGuard` | node-runtime | 1 |
| `struct Hardfork` | node-runtime | 1 |
| `struct PriorityGasPaid` | node-runtime | 1 |
| `struct ValidatorL1StreamTracker` | node-runtime | 1 |
| `struct ScheduledCancel` | orderbook | 2 |
| `struct TwapHeapKey` | orderbook | 1 |
| `struct CumFunding` | risk | 1 |
| `struct UserBalance` | risk | 1 |
| `struct UserState` | risk | 4 |
| `struct UserStateSerde` | risk | 2 |

25 of the 26 belong to other components: foundation generic code (map visitors, `L1Map` readers) is instantiated with their
types, and the `Expected` vtable follows the visitor's owner. 1 go to `foundation` with the `vendored-crates` tag
that their slot windows carry. The window ids start `node115-fdc-expected-vtable-`.

Revision 2026-12-23 (b): 2 more pairs (0x64257f0, 0x6480440, `struct DepositVoteStats`, bridge, 64 B) were dropped
because main registered them first in research/data-windows/fp-bridge-expected-vtables.json.

Revision 2026-12-23: 22 of the first 50 pairs (704 B) were dropped before landing because main registered the same
extents first (`node115-vaults-relro-*` and `node115-serde-expected-*` windows). `vtables.py --write` skips any target
that another data window overlaps, so those rows are no longer listed.

## What this does not show

- 106 of the 157 targets stay open. 98 rows of targets.tsv do not pair: 13 `[0, 0, 1]` vtables whose slot is not a
  25-byte `write_str` body (assets `risk-codecs` slots, `0x63ffe60` rust-core, `0x6480000` action-wire), and 85
  vtables with a non-zero size or several slots (`Debug` and other trait objects), not attempted here. 8 targets have a
  slot that does not start a registered code window. `0x6424c50` was already registered by consensus.
- The owner is the registry's owner of the slot function at `--write` time; if that window moves, rerun `--write`.
- The slot bodies are counted under their code windows, not here.

## Check

```sh
git lfs pull
python3 -B research/work-items/RE-001-node115-foundation-expected-vtables/vtables.py
python3 -B tools/run_tests.py --only test_foundation_expected_vtables_115.py
```
