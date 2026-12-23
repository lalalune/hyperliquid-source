# RE-008 #3926: 48 `dyn serde::de::Expected` vtables of consensus visitor types, compared with compiled ones

- Component: `consensus`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and body compared below. Inference for the type names, which
  come from the `expecting` texts. Registers 48 `.data.rel.ro` data windows (1,536 bytes) in
  [fp-consensus-expected-vtables.json](../../data-windows/fp-consensus-expected-vtables.json). No code window and no gate change.

## Method

[vtables.py](vtables.py) is the script of [RE-009-node115-abci-expected-vtables](../RE-009-node115-abci-expected-vtables/README.md)
with the crate name, shard, issue and component changed. It scans every `R_X86_64_RELATIVE` entry of #115 for a 32-byte
vtable `[0, 0, 1, fn]` whose only dynamic relocation is that entry at offset 24, and pairs it with the vtable of the
[crate](crate/src/main.rs) that declares one unit visitor per text below. A pair needs the 32 bytes equal, slot bodies of
the same length with the same rip-relative fields, bytes equal outside those fields, and the same loaded text (length in
`edx`). No node vtable pairs with two rebuilt ones.

The texts were chosen from the vtables whose slot function starts a registered first-party `consensus` code window at
main `93c1e87919` (48 such vtables, all uncovered by data windows). The scan pairs exactly those 48 and no vtable with a
slot owned elsewhere.

## Result: 48 vtables equal

[offline.log](offline.log) lists every pair. By `expecting` text:

| Text | Vtables |
| --- | ---: |
| `tuple struct SignatureTracker` | 12 |
| `struct Mempool` | 5 |
| `struct BuildBlockContext` | 5 |
| `struct ValidatorHardPolicy` | 5 |
| `struct MakeQuorumState` | 5 |
| `struct ValidatorConfig` | 4 |
| `tuple struct ColdHardVoter` | 3 |
| `tuple struct L1Hash` | 3 |
| `enum SignatureTrackerName` | 3 |
| `struct HeartbeatJailingConfig` | 2 |
| `tuple struct Validator` | 1 |

For every one: the 32 node bytes equal the rebuilt vtable (null drop, size 0, align 1, zero word at offset 24); the only
dynamic relocation in both extents is `R_X86_64_RELATIVE` at offset 24; its node addend is a 25-byte `expecting` body equal
to the rebuilt one outside its rip-relative string displacement (offsets 14..17), loading the same text.

The 48 vtables point to 28 distinct slot functions, each the start of a registered `consensus` code window without a
dependency tag at main `93c1e87919`, so the vtables take the owner of their slots. The slot bodies are counted under those
code windows, not here. `overlaps.py` reports no overlap with registered data windows.

Inference, carried over from the slots: `MakeQuorumState`, `ColdHardVoter` and `L1Hash` are named in L1 state too; if a
later review moves their `expecting` windows to another owner, these vtables move with them (11 windows).

## Build

rustc 1.95.0, `serde_core` 1.0.229 (locked, [Cargo.lock](crate/Cargo.lock) copied from the abci packet),
`opt-level = 3`, 16 codegen units, `lto = "thin"`, v0 symbol mangling ([crate/.cargo/config.toml](crate/.cargo/config.toml)),
so that the slot symbols name their visitor type. [rebuild.log](rebuild.log): a second build into a fresh target directory
gives a byte-identical ours.elf.

## Limits

Only `dyn Expected` vtables with one method and a null drop are covered. 41 vtables of the same shape have slots that no
registered window starts; none of their slot bodies loads an `expecting` text with a length in `edx` (the same `shape` check), so none is a visitor vtable of this kind.

## Reproduce

```sh
python3 research/work-items/RE-008-node115-consensus-expected-vtables/vtables.py
python3 tools/run_tests.py --only tests/test_consensus_expected_vtables_115.py
(cd research/work-items/RE-008-node115-consensus-expected-vtables/crate && cargo +1.95.0 build --release --offline --locked)
```
