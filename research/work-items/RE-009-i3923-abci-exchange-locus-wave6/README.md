# RE-009-i3923-abci-exchange-locus-wave6

Clean-room Rust (`rustc 1.95.0`, `#![forbid(unsafe_code)]`, zero external Cargo dependencies) reconstruction of **5 large previously uncompared first-party Node #115 `abci` (#3923) `rmp_serde` `SerializeStruct` FDEs (`+5,627 B`, `4,901/5,627 B = 87.10%` raw-equal, `210` relocs, `0` non-reloc diffs)**:

- **Target binary:** Linux x86-64 Node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Reconstructed FDEs (5 FDEs, 5 unique shapes, 0 non-reloc diffs):**
  1. `0x28b7cf0` (`679 B`, 25 relocs): 10-field `Locus` sub-struct (`Sub10`)
  2. `0x29a67c0` (`844 B`, 28 relocs): 15-field `abci` state struct (standalone)
  3. `0x2a8b860` (`849 B`, 30 relocs): standalone `Locus` (17 fields)
  4. `0x2c6bee0` (`2,336 B`, 95 relocs): standalone `Exchange` (59 fields, out-of-line `Locus`)
  5. `0x5673ff0` (`919 B`, 32 relocs): 15-field `abci` state struct (`serialize_field` wrapper)

## Verification

```bash
python3 -B -O research/work-items/RE-009-i3923-abci-exchange-locus-wave6/verify.py --verify --rebuild
python3 -B -O -m unittest tests/test_abci_i3923_exchange_locus_wave6_115.py
```
