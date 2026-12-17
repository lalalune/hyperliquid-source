# RE-004 Node #115 `assets` Live-Emulated Behavior Differential Suite

This packet executes pinned Linux x86-64 node #115 machine code inside the shared
offline x86-64 interpreter `tools/x86_115.py` (never executing the captured binary;
its bytes are read strictly as data after SHA-256 verification) and differentially
verifies the Rust `assets` reconstruction (`src/node115-assets` + owned micro-crates)
against **243** live-emulated vectors across **14** `#115` functions, plus **10**
live `#115` instruction-mutation corruption controls.

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `assets` (Issue #3908)
- **Purpose:** Closes the Dec 11 `review.json` `behavior` gap (replacing hand-written
  expectations with live `#115` machine-code differential execution across price, size,
  notional, decimal, wire-qty, spot/perp metadata, and bounds/overflow/panic paths).

## Emulated Node #115 Functions (`vectors.tsv`, 243 vectors across 14 FDEs)

| # | Function | `#115` FDE | Size | Vectors | Verified Semantics |
| --- | --- | --- | ---: | ---: | --- |
| 1 | `sub256_borrow` | `0x2ccdd80..0x2ccddb1` | 49 B | 12 | 256-bit unsigned subtraction & multi-limb borrow propagation |
| 2 | `five_significant_digits` | `0x269d520..0x269d69d` | 381 B | 40 | 5-sig-digit price rounding across all 16 decade thresholds up to `u64::MAX` |
| 3 | `scale_nonneg_i64_by_f64_clamped` | `0x46a6aa0..0x46a6b4a` | 170 B | 22 | Non-neg `i64 * f64`, NaN/Inf/neg-factor clamp to `0`, `> 2^63-1024` saturation to `i64::MAX`, negative `raw` panic |
| 4 | `mixed_tuple_threshold` | `0x2c6f290..0x2c6f2f4` | 100 B | 15 | Signed/unsigned `(i32, u32, u32)` comparison + saturating `+5000` fallback |
| 5 | `wire_qty_decimal96_normalize` | `0x41c57f0..0x41c5b83` | 915 B | 21 | `i64 -> Decimal96(scale=8)` trailing-10 stripping via `0x64e95c8` hook + negative panic |
| 6 | `spot_token_wei_per_sz` | `0x3c4b280..0x3c4b30c` | 140 B | 31 | `10^(wei - sz)` ladder (`0..=19`) + underflow/overflow panics |
| 7 | `spot_checked_sz_to_wei` | `0x3c4b1a0..0x3c4b274` | 212 B | 16 | Checked `raw_sz * 10^(wei - sz)` (`Some`/`None`) + OOB/underflow/overflow panics |
| 8 | `spot_usdc_wei_per_base_sz` | `0x3c49360..0x3c49433` | 211 B | 19 | `10^(usdc.wei - base.sz)` + empty-tokens/OOB/underflow/overflow panics |
| 9 | `spot_has_usdc_spot` | `0x3c49df0..0x3c49e6a` | 122 B | 6 | `token.spots` scan for quote `0` (USDC) + OOB token/spot panics |
| 10 | `spot_px_to_f64` | `0x50be9e0..0x50bea85` | 165 B | 13 | Spot `Px -> f64` bit-exact via `.rodata 0x91b7c0` `POW10_F64` + OOB/underflow panics |
| 11 | `spot_sz_to_f64_zero_fast` | `0x50bebc0..0x50bec45` | 133 B | 10 | Zero-short-circuiting spot `Sz -> f64` (bit-exact) + OOB panics |
| 12 | `perp_px_to_f64` | `0x50bea90..0x50beb2f` | 159 B | 14 | Perp `Px -> f64` (`perp_id/10_000 == pdi`, `sz_dec < 7`, `POW10_F64[6-sz_dec]`) + panics |
| 13 | `perp_sz_to_f64_zero_fast` | `0x50beb30..0x50bebba` | 138 B | 9 | Zero-short-circuiting perp `Sz -> f64` (bit-exact) + PDI/OOB panics |
| 14 | `spot_set_deployer_fee_share` | `0x2c58880..0x2c58947` | 199 B | 15 | `<= 100_000`, strictly decreasing, Mainnet (`chain==3`) legacy `token <= 195` rule, exact `.rodata` error messages + OOB panic |

## Negative Instruction-Mutation Corruption Controls (`10/10` rejected)

`emulate.py --self-test` patches 10 distinct `#115` machine-code bytes in-memory
(`sub256_sbb_to_sub`, `five_sig_threshold_tamper`, `scale_nonneg_js_to_jns`,
`mixed_tuple_setl_to_setb`, `wire_qty_js_to_jns`, `wei_per_sz_pow10_10_to_11`,
`checked_sz_setno_to_seto`, `usdc_wei_pow10_10_to_11`, `perp_px_szdec_limit_7_to_6`,
`fee_share_chain_3_to_4`) and verifies that EVERY patch alters emulated output.

## Rust Offline Differential Verification

`src/node115-assets/tests/behavior_differential_115.rs` replays all **243/243**
emulated vectors directly against `node115_assets`, `node115-sub256-borrow`, and
`node115-mixed-tuple-threshold` (including exact IEEE-754 `f64::to_bits()` agreement,
`Decimal96` word agreement, error-string agreement, and panic/bounds agreement) plus
`Px`/`Sz`/`Szi`/`Ntl`/`Ntli`/`Wei`/`Usdc`/`UsdcSigned` `OverflowSink` saturation
tests, under clean empty-`CARGO_HOME` `cargo +1.95.0 test --offline --locked` with
**0** `crates.io` registry entries.

## Reproduce & Verify

```sh
python3 research/work-items/RE-004-node115-assets-behavior-differential/emulate.py --self-test
python3 -m unittest tests.test_assets_behavior_differential_115 -v
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-assets/Cargo.toml
```
