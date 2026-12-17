# RE-006: Node #115 `orderbook` FDE Wave 3 (`Book::serialize` + Field Serializers)

## Target
- **Binary:** `artifacts/node/115/hl-node` (Linux x86-64 node #115)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `orderbook` (`RE-006`, GitHub Issue `#3915`)
- **Compiler:** `rustc 1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `#![forbid(unsafe_code)]`, `0` `crates.io` registry entries in `harness/Cargo.lock`, verified under empty `CARGO_HOME`)

## Scope & Results
- **36 complete `.eh_frame` `.text` FDEs** (`16,383 B` total, `15,244 B` raw-equal, `0` non-relocation byte differences, `0` extent mismatches):
  - `Book::serialize` owned `Vec<u8>` (BookOrders newtype, `4 × 1,007 B = 4,028 B`): `0x23f7e60`, `0x23f8250`, `0x5914390`, `0x5914a90`
  - `Book::serialize` borrowed `&mut Vec<u8>` (BookOrders newtype, `4 × 638 B = 2,552 B`): `0x23f7960`, `0x23f7be0`, `0x5913e10`, `0x5914e80`
  - `Book::serialize` owned `Vec<u8>` (direct `OrderSlab` `bod`, `2 × 995 B = 1,990 B`): `0x38cd250`, `0x38cdbb0`
  - `Book::serialize` borrowed `&mut Vec<u8>` (direct `OrderSlab` `bod`, `2 × 626 B = 1,252 B`): `0x38ccfd0`, `0x38cd640`
  - `Book::user_states` `Compound::serialize_field` (`6 × 412 B` owned + `6 × 286 B` borrowed = `4,188 B`): `0x2458a90`, `0x2459390`, `0x3919ea0`, `0x391a240`, `0x59d84f0`, `0x59d9420`, `0x24588e0`, `0x2459ca0`, `0x391a120`, `0x391b540`, `0x59d88a0`, `0x59d9190`
  - `Book::last_trade_px` `Compound::serialize_field` (`3 × 258 B` owned + `3 × 145 B` borrowed = `1,209 B`): `0x2458740`, `0x3918b30`, `0x59d8160`, `0x2459530`, `0x391b4a0`, `0x59d8f50`
  - `Book::total_sz` `Compound::serialize_field` (`3 × 243 B` owned + `3 × 145 B` borrowed = `1,164 B`): `0x2458370`, `0x3918c40`, `0x59d8dc0`, `0x2458020`, `0x3919290`, `0x59d95c0`
- **Negative controls:** `6/6` rejected (non-relocation byte flip, truncated FDE boundary, dropped relocation, wrong target digest, swapped VA, duplicate VA).

## Verification
```bash
python3 research/work-items/RE-006-node115-orderbook-fde-wave3/verify.py --self-test --rebuild
python3 -m unittest -v tests/test_orderbook_fde_wave3_115.py
```
