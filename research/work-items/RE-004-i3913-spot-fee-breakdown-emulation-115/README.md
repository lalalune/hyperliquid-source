# RE-004 (`#3913`): Offline `#115` Emulation & Pure-Rust Integration of Detailed Spot Fee Breakdown `0x3c16680` (`3,344 B`) and Callers `0x3c11de0` / `0x3c00900`

- **Component ID**: `fees` (`RE-004`), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `7fc43b933f9f4a71e389f6d057558af1a8da10b5`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE intervals for all 18 functions, direct `.text` `E8` caller scan (`0x3c00a4c` in `0x3c00900` and `0x3c11fcb` in `0x3c11de0` are the sole direct callers), 11 RELATIVE GOT slots, 6 `Location` records, 6 `.rodata` `f64` constants, 65 native emulation vectors (`vectors.jsonl`), exact 21-byte tagged target enum at `group_row + 0x78..+0x8d` in `0x3c00900`, and exact instruction coverage (`710/727` insns in `0x3c16680` = `100%` of all non-unwind reachable instructions).
  - **Inferences**: Rust struct/field/enum names (`SpotFeeBreakdown`, `SpotFeeMarketConfig`, `SpotFeeGroupTarget`, `SpotPricingMode`, etc.) describe observed binary behavior; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: stack unwinding through the 16 landing-pad instructions (`0x3c1734b..0x3c17390`), byte-identity compilation of `0x3c16680` (covered separately by historical census packet `RE-004-fees-spot-quote`), and trees of height `>= 8`.

## Binary-Grounded Findings

1. **Exact closure (`18` `.eh_frame` FDEs executed natively with zero mocked domain lookups)**:
   - `0x3c16680..0x3c17390` (`3,344 B`, `727` insns): detailed spot fee breakdown.
   - `0x3c11de0..0x3c12005` (`549 B`, `128` insns): spot fill fee caller (`call 0x3c16680` at `0x3c11fcb`), selecting `SpotPricingMode` via `0x3d4e450` / `0x3c07600`, reading `scale` from `A+0x1c8`, and resolving optional group `multiplier` via `A+0x58 -> A+0xe8`.
   - `0x3c00900..0x3c00bce` (`718 B`, `162` insns): spot fee group preview caller (`call 0x3c16680` at `0x3c00a4c` with `settle = false`, `pricing = Scaled (2)`, `cross = true`, `builder = None`).
   - All helpers executed as real `#115` machine code: `0x3c17390` (active referral discount), `0x3c154d0` (builder incremental staking discount), `0x3c15810` (referrer reward fraction), `0x4561f70` (`VecDeque` ring iterator), `0x37c6220` (`BTreeMap` step iterator), `0x4716f00` (tracker user `IndexMap::get`, 0/1/hashed), `0x4717440`/`0x47172c0`/`0x45927a0` (SipHash), `0x3ee6280`/`0x3ed2180`/`0x3ed2280` (`hashbrown::RawTable` probes), `0x3d4e450` (`SpotPricingMode`, both B-tree and `VecDeque` binary search `0x4556d70`), and `0x3c07600` (token classification). Only runtime allocator/memcpy/overflow-report/panic GOT slots are hooked.
2. **Exact `21`-byte tagged enum at `group_row + 0x78..+0x8d` in `0x3c00900`**:
   - `0x3c00ac7..0x3c00b2e` reads `tag = [row+0x78]`, `byte0 = [row+0x79]`, and copies the 19 bytes `[row+0x7a..+0x8d]` (`movups` 16 B at `+0x7a` + overlapping `mov` 4 B at `+0x89`). When `tag != 2`, `[row+0x79..+0x8d]` is a 20-byte recipient `UserAddress` written to `[out+0x91..+0xa5]` (`[out+0x90] = tag`), leaving `[out+0xa5]` untouched. When `tag == 2`, `0x3c00900` STILL executes `0x3c16680` first (preserving volume overflow reports or panics), then writes `[out+0x00] = 2`, `[out+0x08] = byte0` (rejection code). Missing groups reject immediately with code `4` (`0x3c00a6d`) without calling `0x3c16680`.
3. **Evaluation order & overflow sites in `0x3c16680`**:
   - Active/previous legs (and `0x3c17390` volume-fold overflow reports at `0x646e990` `l1/src/qtys/impl_ntl.rs:682:1`) run BEFORE the `notional < 2^63` check (`0x3c16f74`, `unwrap_failed` at `0x6476588` `l1/src/qtys/mod.rs:847:1`).
   - Special addresses `[0xff; 20]` and `[0xfe; 20]` zero active/previous rates without map lookup, yet still invoke `0x3c17390` on non-negative legs and still apply explicit builder charges when `settle = true`.
   - Float-to-`i64` truncation maps non-finite (`±inf`, `NaN`) to `0` (`0x3c16a21..0x3c16a24`) and clamps finite values to `[i64::MIN, i64::MAX]`.
   - `debit + builder_charge` saturation reports `0x64765d0` (`l1/src/qtys/mod.rs:833:1`); `split` signed subtraction overflow reports `0x64935f8` (`l1/src/qtys/impl_ntl.rs:70:1`) on both preview (`0x3c16be4`) and settle (`0x3c1719b`) paths.
   - When `fee > 0`, no positive builder reward applies, and the user has a referrer, `referral` is ALWAYS `Some(SpotReferralCredit { amount, recipient })` even when `amount == 0` (e.g., volume `>= 100_000_000_000` or non-positive reward fraction).
4. **Reachable instruction completeness (`710 / 727` in `0x3c16680`)**:
   - The 17 unvisited instructions are verified by `verify.py` to be strictly `0x3c16c06` (unreachable `+inf` builder-fee zeroing, since `(u64::MAX as f64 / 100_000.0) * (i64::MAX as f64) ~ 1.701e33 <= 1.71e33 < f64::MAX`) and the 16 unwind landing-pad instructions `0x3c1734b..0x3c17390`.

## Pure-Rust Integration

- New module `src/node115-fees/src/spot_fee_breakdown.rs` (exported and re-exported in `src/node115-fees/src/lib.rs`, `#![forbid(unsafe_code)]`, 0 new external crates, 100% backwards-compatible with existing `node115-fees` APIs and downstream crates):
  - `SpotFeeTracker::{active_referral_discount, builder_incremental_discount, referrer_reward_fraction, spot_fee_breakdown}` (`0x3c17390`, `0x3c154d0`, `0x3c15810`, `0x3c16680`)
  - `SpotFeeMarketConfig::{classify_token, spot_pricing_mode, quote_spot_fill_fee, quote_spot_group_preview}` (`0x3c07600`, `0x3d4e450`, `0x3c11de0`, `0x3c00900`)
  - `SpotFeeBreakdown::to_fill_quote_record` bridging directly into `spot_fill::settle_spot_fill` (`0x3c10000`).
- New integration test `src/node115-fees/tests/spot_fee_breakdown_115.rs`: zero-dependency pure-Rust JSONL parser replaying all 65 `#115`-emulated vectors (outputs + exact overflow-site sequences + error paths) and verifying settlement bridge into `settle_spot_fill`.

## Reproduce & Verify

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/verify.py --check | diff -u research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/offline.log -
python3 -O research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/node115-fees/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-fees/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-fees/Cargo.toml --offline --locked --no-deps --all-targets
cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs | `18 / 18` verified & executed natively |
| Direct `.text` callers of `0x3c16680` | `2 / 2` (`0x3c00a4c` in `0x3c00900`, `0x3c11fcb` in `0x3c11de0`) |
| Emulated vectors | `65` (`54` direct, `7` `caller_fill`, `4` `caller_group`), `82,628` live steps (`65/65` `OUT` poison-independent across `0xA5`/`0x00`/`0xCC`) |
| `0x3c16680` instruction coverage | `710 / 727` (`710 / 710` non-unwind reachable; `1` unreachable `+inf`, `16` landing pad) |
| `vectors.jsonl` SHA-256 | `ba9bd2f4cf99b8aefb9644a98d3954171677334fb09317c658f9f86e1072dd3c` |
| Surgical ELF mutants (GNU `objdump`-verified) | `16 / 16` KILLED |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `12 / 12` KILLED |
| Pure-Rust cross-check (`spot_fee_breakdown_115`) | `65 / 65` vectors + overflow sequences + `settle_spot_fill` bridge PASS |
