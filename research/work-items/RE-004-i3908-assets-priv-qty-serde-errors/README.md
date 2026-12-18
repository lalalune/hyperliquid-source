# RE-004-i3908-assets-priv-qty-serde-errors

Clean-room Rust reconstruction (`#![forbid(unsafe_code)]`, zero external Cargo dependencies, `rustc 1.95.0`) of **30 strictly disjoint first-party `assets` (`#3908`, `l1/src/qtys/*`) private-quantity serde error formatter FDEs (`1,969 B`)** in Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) at **0 non-relocation byte diffs** (`1,489 B` raw-equal; every relocation field masked, see records.json).

## Covered FDEs (30 windows, 18 compiled shapes, 1,969 B)

- **11 × 69 B (`759 B`) — `rmp_serde::decode::Error::custom(format!(...))`:**
  - `PxPriv` (`0x3bd0030` intermediate u64, `0x3bd0120` i64, `0x3bd08a0` u64)
  - `SzPriv` (`0x41facb0` i64)
  - `SziPriv` (`0x41fbbc0` u64)
  - `NtlPriv` (`0x41fb020` i64)
  - `NtliPriv` (`0x41fcff0` u64)
  - `BigNtlPriv` (`0x41fd640` i64)
  - `WeiPriv` (`0x25cdd50`, `0x41fbc10`, `0x4d61a00` i64)
- **15 × 62 B (`930 B`) — `serde_json::Error::custom(format!(...))`:**
  - `PxPriv` (`0x23bd330`, `0x3bd0860` u64)
  - `SzPriv` (`0x2b93c30`, `0x41fac70` i64)
  - `SziPriv` (`0x25cdd10`, `0x41fbb80` u64)
  - `NtlPriv` (`0x2d11460`, `0x41fb070`, `0x4d612c0` i64)
  - `NtliPriv` (`0x23bbc50`, `0x41fd040` u64)
  - `BigNtlPriv` (`0x25cef60`, `0x41fd690` i64)
  - `WeiPriv` (`0x25cdda0`, `0x41fbc60` i64)

- **4 × 70 B (`280 B`, added 2026-12-17 by assets-p01) — `Err(serde_json::Error::custom(format!(...)))` returned as a 16-byte `Result<u64, Error>` (`eax = 1`, error in `rdx`):**
  - `PxPriv` converting to intermediate u64 when visiting i64 (`0x23bcba0`, `0x3bd0080`)
  - `PxPriv` when visiting i64 (`0x23bcbf0`, `0x3bd00d0`)
  - Observed: each calls the same `custom` helper as the 62 B json formatter in its unit (`0x2e324f0` near `0x23bd330`, `0x46f3350` near `0x3bd0860`); the callers (`0x269c…`, `0x3f0f…`) pass `&i64` and read only `rdx`.
  - Build note: the reconstructed functions are `pub`. As private functions in one codegen unit, LLVM IPSCCP folds the constant `Err` tag into the caller and the body ends without `mov rdx, rax; mov eax, 1` (62 B; see offline.log). In #115 the caller is in another unit, so the tag stays.

Every target's exact `.rodata` Rust 1.95 format template string (`invalid value {} for <Type> when visiting <i64|u64>`) is independently decoded and verified against `artifacts/node/115/hl-node`.

## Verification

```bash
python3 research/work-items/RE-004-i3908-assets-priv-qty-serde-errors/verify.py --self-test
python3 -m unittest tests.test_assets_i3908_priv_qty_serde_errors_115 -v
```
