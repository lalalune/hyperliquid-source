# RE-001-i3928-core-logic-wave4

Clean-room Rust (`rustc 1.95.0`, `#![forbid(unsafe_code)]`, ThinLTO `codegen-units=16`, `tikv-jemallocator = "=0.6.0"`, offline `--locked`) reconstruction of **3 previously uncompared first-party Node #115 `staking` (#3928) `L1Set`/`L1Map` drop glue FDEs (`+911 B`, `848/911 B = 93.08%` raw-equal, `16` relocs, `0` non-reloc diffs)**:

- **Target binary:** Linux x86-64 Node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Reconstructed FDEs:**
  1. `0x3cedcd0` (`171 B`, `163/171 B = 95.32%` raw-equal, 2 relocs): `drop_in_place<L1Set<TimeKey>>`
  2. `0x3cf5c30` (`362 B`, `334/362 B = 92.27%` raw-equal, 7 relocs): `drop_in_place<(L1Map<[u8; 32], ()>, L1Set<TimeKey>)>`
  3. `0x3d05970` (`378 B`, `351/378 B = 92.86%` raw-equal, 7 relocs): `drop_in_place<Option<(L1Map<[u8; 32], ()>, L1Set<TimeKey>)>>`

## Verification

```bash
python3 -B -O research/work-items/RE-001-i3928-core-logic-wave4/verify.py --self-test --rebuild
python3 -B -O -m unittest tests/test_staking_i3928_core_logic_wave4_115.py
```
