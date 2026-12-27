# RE-001-node115-fill-closed-pnl-dir-44889f0

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` FDE `0x44889f0..0x4488dfb` (`1,035 B`, FDE `#81397` / `0xebcf40`, CIE `0xca6ed8`, `NO-LSDA`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x44889f0..0x4488dfb` (`1,035 B`, file offset `0x44879f0`, body `sha256: 1a102abb38c8287803afe9fe302596949d41a52317a7ac1a23c6a60ce8db1ba0`)
- **Caller:** indirect GOT call at `0x545fd95` through RELA slot `0x64eaad0` inside `0x545fa30..0x5460922` (FDE `#106450`); `0` direct calls.
- **Semantic Role:** First-party `risk` perpetual fill `closed_pnl` and direction string classifier (`(f64, &'static str)`):
  - Converts raw `sz` (`POW10_SZ[sz_decimals]`) and `px` (`POW10_PX[6 - sz_decimals]`) via `PerpMeta` (`l1/src/perp_meta.rs:163:38` `Option::unwrap_failed`, `l1/src/perp_meta.rs:287:28` `panic_const_sub_overflow`).
  - Converts `sz` to signed `i64` (`l1/src/qtys/mod.rs:848:1` `Result::unwrap_failed` on `TryFromIntError`), applies `Side` (`Bid => +sz`, `Ask => -sz`), and computes `end_pos` via saturating add with `foundation::overflow_event(0, Location::caller())` (`0x4524e40`, `l1/src/qtys/impl_sz.rs:39:1`).
  - Computes `closed_pnl = (entry_px_f - px_f) * signed_closed_sz` when `start_entry_ntl` is `Some(ntl)` with `ntl != 0` and `entry_px = ntl / |start_pos| > 0`, closing `sz` on full/partial close and `|start_pos|` on flip (`0.0` when adding to an existing position).
  - Classifies direction into `"Open Long"`, `"Open Short"`, `"Short > Long"`, `"Long > Short"`, `"Close Short"`, or `"Close Long"`.
- **Cleanliness:** `0` external crates, `0` vendored crates, `0` registry sources in `Cargo.lock`, `0` non-standard `-C llvm-args`, `#![forbid(unsafe_code)]` on all 4 workspace crates (`foundation`, `l1`, `risk`, `fill_closed_pnl_dir_44889f0`).

## Verification Metrics

- **Extent:** `1,035 / 1,035 B` exact
- **Non-relocation equality:** `919 / 919 B` (`100.00%`), `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Relocations:** `29 / 29` exact (`25` `R_X86_64_PC32` + `4` `R_X86_64_GOTPCREL`: `core::option::unwrap_failed`, `foundation::overflow_event`, `core::result::unwrap_failed`, `core::panicking::panic_const::panic_const_sub_overflow`)
- **Unwind:** exact `36`-op CFA unwind program (`0x48 B` FDE, `cfa=rsp+112`), `NO-LSDA` on both target and compiled object
- **Negative controls:** `9 / 9` rejected live, `8 / 8` rejected offline

## Commands

```bash
python3 research/work-items/RE-001-node115-fill-closed-pnl-dir-44889f0/verify.py --check --controls
python3 research/work-items/RE-001-node115-fill-closed-pnl-dir-44889f0/verify.py --rebuild --controls
python3 -m unittest tests/test_fill_closed_pnl_dir_44889f0_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-fill-closed-pnl-dir-44889f0/harness/Cargo.toml
(cd research/work-items/RE-001-node115-fill-closed-pnl-dir-44889f0 && sha256sum -c MANIFEST.sha256)
```
