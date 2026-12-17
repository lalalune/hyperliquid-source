# RE-006: Node #115 `orderbook` FDE Wave 4 (`TwapState` + `TwapSpec` Field Serializers)

## Target
- **Binary:** `artifacts/node/115/hl-node` (Linux x86-64 node #115)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `orderbook` (`RE-006`, GitHub Issue `#3915`)
- **Compiler:** `rustc 1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `#![forbid(unsafe_code)]`, `0` `crates.io` registry entries in `harness/Cargo.lock`, verified under empty `CARGO_HOME`)

## Scope & Results
- **24 complete `.eh_frame` `.text` FDEs** (`7,192 B` total, `0` non-relocation byte differences, `0` extent mismatches):
  - `TwapState::serialize` owned `Vec<u8>` (`2 × 806 B = 1,612 B`): `0x38c66f0`, `0x38c7310`
  - `TwapState::serialize` borrowed `&mut Vec<u8>` (`2 × 603 B = 1,206 B`): `0x38c6d60`, `0x38c7640`
  - `TwapState::E` (`3 × 224 B` owned + `3 × 145 B` borrowed = `1,107 B`): `0x2e47ac0`, `0x391a040`, `0x5aaf290`, `0x2e47020`, `0x3919b40`, `0x5aaf910`
  - `TwapState::S` (`3 × 224 B` owned + `3 × 145 B` borrowed = `1,107 B`): `0x2e48c60`, `0x39194c0`, `0x5aaff60`, `0x2e48540`, `0x3918a90`, `0x5aafe20`
  - `TwapSpec::sp` (`Option<NonZeroU64>`, `3 × 314 B` owned + `3 × 322 B` borrowed = `1,908 B`): `0x2e475a0`, `0x3918950`, `0x5ab02c0`, `0x2e47450`, `0x39199f0`, `0x5aae170`
  - `TwapSpec::d` (`f64`, `2 × 126 B` borrowed = `252 B`): `0x2e48d40`, `0x5aafa10`
- **Negative controls:** `6/6` rejected.

## Verification
```bash
python3 research/work-items/RE-006-node115-orderbook-fde-wave4/verify.py --self-test --rebuild
python3 -m unittest -v tests/test_orderbook_fde_wave4_115.py
```
