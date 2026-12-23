# RE-009 #3923: 78 `dyn serde::de::Expected` vtables of abci visitor types, compared with compiled ones

- Component: `abci`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and body compared below. Inference for the type names, which
  come from the `expecting` texts. Registers 78 `.data.rel.ro` data windows (2,496 bytes). No code window and no gate change.

## Method

This packet reuses the method of [RE-006-i3915-orderbook-expected-vtables](../RE-006-i3915-orderbook-expected-vtables/README.md).
[vtables.py](vtables.py) is that script with three changes:

- the node side scans every `R_X86_64_RELATIVE` entry of #115 for a 32-byte vtable `[0, 0, 1, fn]` whose only dynamic
  relocation is that entry at offset 24 (the orderbook packet read them from its data inventory instead);
- the rebuilt side reads the `Expected::fmt` slots of the [crate](crate/src/main.rs), which declares one unit visitor per
  abci `expecting` text;
- windows are registered under `abci` in [fp-abci-expected-vtables.json](../../data-windows/fp-abci-expected-vtables.json).

A node vtable pairs with a rebuilt one only when the 32 bytes are equal, the slot bodies have the same length and the same
rip-relative fields, their bytes are equal outside those fields, and the text each body loads (length in `edx`) is the same.
No node vtable pairs with two rebuilt ones.

## Result: 78 vtables equal

[offline.log](offline.log) lists every pair. By `expecting` text:

| Text | Vtables |
| --- | ---: |
| `enum QuorumStatus` | 21 |
| `struct HardforkHashTracker` | 10 |
| `struct HashHardQuorum` | 10 |
| `struct HashSignatureTracker` | 10 |
| `struct AbciStateDe` | 5 |
| `unit struct ColdHardQuorumPolicy` | 5 |
| `unit struct NoopHardQuorumPolicy` | 5 |
| `tuple struct AbciDigest` | 3 |
| `tuple struct L1TxHash` | 3 |
| `struct ColdQuorumL1Hash` | 2 |
| `struct LtHash` | 2 |
| `struct LtHashes` | 2 |

For every one: the 32 node bytes equal the rebuilt vtable (null drop, size 0, align 1, zero word at offset 24); the only
dynamic relocation in both extents is `R_X86_64_RELATIVE` at offset 24; its node addend is a 25-byte `expecting` body equal
to the rebuilt one outside its rip-relative string displacement (offsets 14..17), loading the same text.

The 78 vtables point to 30 distinct slot functions. At main `62695bb74d` every slot function is the start of a
registered `abci` code window without a dependency tag, so the vtables take the `abci` owner of their slots. The slot
bodies are counted under those code windows, not here. No registered data window overlaps the 78 extents (checked against
`research/catalogue/byte-coverage.json` at the same commit).

## Build

rustc 1.95.0, `serde_core` 1.0.229 (locked, [Cargo.lock](crate/Cargo.lock) copied from the orderbook packet),
`opt-level = 3`, 16 codegen units, `lto = "thin"`. [crate/.cargo/config.toml](crate/.cargo/config.toml) selects v0 symbol
mangling, so that the slot symbols name their visitor type; mangling does not change the code or data bytes compared
here. [rebuild.log](rebuild.log): a second build from the crate directory gives a byte-identical ours.elf.

## Limits

Only `dyn Expected` vtables with one method and a null drop are covered. Other abci single-method vtables seen in the same
scan (Debug and Display impls with size 8, 16 or 32, for example `0x64ab130` and `0x64b6a00`) are not compared here.

## Reproduce

```sh
python3 research/work-items/RE-009-node115-abci-expected-vtables/vtables.py
python3 tools/run_tests.py --only test_abci_expected_vtables_115.py
(cd research/work-items/RE-009-node115-abci-expected-vtables/crate && cargo build --release --offline --locked)
```
