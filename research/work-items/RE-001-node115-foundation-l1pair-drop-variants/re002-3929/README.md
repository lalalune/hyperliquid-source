# RE-002 #3929 · Foundation L1 pair drop ownership

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static archive replay only. No captured code ran.

## Evidence

The test at `0b77aa17e1652ebc341d2cbe7e65e028b027ce86` stopped at the fourth
window ([before.log](before.log)). The original shard from
`2ba9f2954d931b0bc1721213a3f568d22a42edb5` used `windows.json`.
Wave 3 evidence from `c86ffdfb6562f85a77ac21c03e982081d81e080c` was integrated
in `bfc405618ae0c9da9dc2ce8cb209dc89e77e0906`. The registry retains the
original owner under `prior_candidate` for 23 of 51 windows. The other 28
still point directly to the original packet.

For ELF VA `[0x1d9f610,0x1d9f77a)`, file offset `0x1d9e610`, original
record 3 uses `bodies.bin` offset 1086 (336/362 raw bytes equal).
Wave 3 record 87 uses `placed.bin` offset 22269 (358/362). The original
seven four-byte PLT32/GOTPCREL fields have addend −4. Wave 3 compares
six literally and masks only PLT32 at +344 (`34 33 ff ff`, destination
`0x1d92aa0`). [after.log](after.log) includes the FDE, hashes, fields,
six rejected in-memory mutations and restored replay. The test rechecks
all 51 original comparisons and all 23 placements with separate masks.
It corrupts a non-relocation byte for every original and a newly literal
field for every placement.

## Reproduce from the repository root

```sh
make index fde-index
python3 tests/test_foundation_l1pair_drop_variants_115.py -v
cargo +stable check --release --workspace --locked --offline --manifest-path research/work-items/RE-001-node115-foundation-l1pair-drop-variants/harness/Cargo.toml --target-dir work/re002-3929/target
```

The Python command went from one failure to four passes. The positive
transcript gives the tested base, patched test hash and exact mutation
commands. Checkout prefixes were removed from the failure logs.
[Cargo check](cargo.log) exited 101 on stable 1.97.1 because the offline
index lacks `tikv-jemallocator`. No rebuild or new byte credit is claimed.
Pinned 1.95.0 reproduction remains for integration. Direct callee identities,
original Rust types and full ELF identity remain open. No gate change.
