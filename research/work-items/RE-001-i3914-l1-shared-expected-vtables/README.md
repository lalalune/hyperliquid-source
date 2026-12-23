# RE-001 #3914: 116 `serde::de::Expected` vtables of l1-shared visitor types, compared with compiled ones

- Component: `l1-shared`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and slot body compared below. Inference for the type names, which
  come from the `expecting` texts. Registers 116 `.data.rel.ro` data windows (3,712 bytes) in
  [fp-l1-shared-expected-vtables.json](../../data-windows/fp-l1-shared-expected-vtables.json). No code window and no gate change.

## Method

[vtables.py](vtables.py) is the script of [RE-008-node115-consensus-expected-vtables](../RE-008-node115-consensus-expected-vtables/README.md)
(itself from the abci packet) with the crate name, shard, issue and component changed, plus one filter: a node vtable is
kept only when its slot starts a registered first-party l1-shared code window. It scans every `R_X86_64_RELATIVE` entry of
#115 for a 32-byte vtable `[0, 0, 1, fn]` whose only dynamic relocation is that entry at offset 24, and pairs it with the
vtable of the [crate](crate/src/main.rs) that declares one unit visitor per text below. A pair needs the 32 bytes equal,
slot bodies of the same length with the same rip-relative fields, bytes equal outside those fields, and the same loaded
text (length in `edx`). No node vtable pairs with two rebuilt ones.

The 18 texts are those of the `[0, 0, 1, fn]` vtables whose slot starts a registered first-party l1-shared window at main
`8f62d87bc7`; none of those vtables was covered by a data window. [owner_filter.py](owner_filter.py)
([owner-filter.log](owner-filter.log)) checks the other direction: no node vtable whose slot loads one of the 18 texts
has a slot outside the l1-shared windows, so the filter drops nothing.

## Result: 116 vtables equal

[offline.log](offline.log) lists every pair. By `expecting` text:

| Text | Vtables |
| --- | ---: |
| `struct RawSignatureTracker` | 50 |
| `struct MultiSigSigners` | 6 |
| `struct MultiSigTracker` | 5 |
| `struct AgentTracker` | 5 |
| `struct Hyperliquidity` | 5 |
| `struct ExtraAgent` | 5 |
| `struct UserAndNonce` | 5 |
| `struct MainAgent` | 5 |
| `struct Context` | 5 |
| `tuple struct SystemNonce` | 3 |
| `enum NoVoter` | 3 |
| `tuple struct NonceSetDe` | 3 |
| `tuple struct Nonce` | 3 |
| `tuple struct FpDecimal` | 3 |
| `tuple struct Decibps` | 3 |
| `tuple struct NRounds` | 3 |
| `tuple struct Round` | 3 |
| `struct MultiSigVecData` | 1 |

For every one: the 32 node bytes equal the rebuilt vtable (null drop, size 0, align 1, zero word at offset 24); the only
dynamic relocation in both extents is `R_X86_64_RELATIVE` at offset 24; its node addend is a 25-byte `expecting` body
equal to the rebuilt one outside its rip-relative string displacement (offsets 14..17), loading the same text.

The 116 vtables point to 52 distinct slot functions. The vtables take the owner of their slots; the slot bodies are
counted under those code windows, not here. `overlaps.py` reports no overlap.

Inference carried over from the slots: the 50 `RawSignatureTracker` vtables have slots in windows with `consensus` in
their id that were moved to l1-shared (owner from the derive string, a5df3d2aaf); `NRounds` stays l1-shared by
agreement with the consensus lead. If a later review moves a slot window, its vtables move with it.

## Build

rustc 1.95.0, `serde_core` 1.0.229 (locked, [Cargo.lock](crate/Cargo.lock) from the consensus packet),
`opt-level = 3`, 16 codegen units, thin LTO, v0 symbol mangling ([crate/.cargo/config.toml](crate/.cargo/config.toml)).
[rebuild.log](rebuild.log): a second build into a fresh target directory gives a byte-identical ours.elf.

## Limits

Only `dyn Expected` vtables with one method and a null drop are covered. Other vtables, `.rodata` strings and
`.data.rel.ro` objects that l1-shared code loads remain open (see the data item of #3914).

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-expected-vtables/vtables.py
python3 research/work-items/RE-001-i3914-l1-shared-expected-vtables/owner_filter.py
python3 tests/test_l1_shared_expected_vtables_115.py
```
