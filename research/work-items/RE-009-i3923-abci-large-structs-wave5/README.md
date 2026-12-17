# RE-009-i3923-abci-large-structs-wave5

Clean-room Rust (`rustc 1.95.0`, `#![forbid(unsafe_code)]`, zero external Cargo dependencies) reconstruction of **10 large previously uncompared first-party Node #115 `abci` (#3923) `rmp_serde` `SerializeStruct` FDEs (`+14,670 B`)** across 5 struct families:

- **Target binary:** Linux x86-64 Node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Reconstructed families (10 FDEs, 7 unique compiled shapes, 0 non-relocation byte diffs):**
  1. `WithdrawalQueue` (2 fields, 2 `L1Map`s, `671 B × 2 = 1,342 B`): `0x2771e90`, `0x5940170`
  2. `SpotClearinghouse` (14 fields incl. `L1Map` + `Option<u64>`, `1,027 B × 2 = 2,054 B`): `0x22e6790`, `0x5aefeb0`
  3. `SpotMeta` (14 fields incl. `L1Map` + `bool`, `1,116 B × 2 = 2,232 B`): `0x2926290`, `0x5a28380`
  4. `DelayedActions` (6 fields, 3 `L1Map`s, named & cmp0 variants, `1,133 B × 2 = 2,266 B`): `0x27551c0`, `0x4d74f40`
  5. `AbciState<A>` -> `Box<ExchangeRaw<A>>` (59 fields) -> `Locus` (17 fields) for `NoopAux` (`A = [u8; 0]`) and `LiveAux` (`A = [u8; 0xb70]`), `3,388 B × 2 = 6,776 B`: `0x5480950`, `0x5481900`

## Verification

```bash
python3 -B -O research/work-items/RE-009-i3923-abci-large-structs-wave5/verify.py --verify --rebuild
python3 -B -O -m unittest tests/test_abci_i3923_large_structs_wave5_115.py
```
