# RE-007 (`#3916`): Offline Node `#115` Emulation of Clearinghouse `0x447fe90`, `0x44859a0`, and `0x3c0c8b0`

Self-contained offline x86-64 emulation packet (via `tools/x86_115.py`) verifying Linux x86-64
`hl-node` `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) across
stale/missing/zero/negative oracle prices and partial/full/flip/underwater closes (both cross and
isolated), cross-checked byte-for-byte against `src/clearinghouse`.

Nothing executes the captured binary; `verify.py` reads ELF bytes strictly through `tools/x86_115.py`.

## Anchored Node `#115` Primary FDEs

| Address | Exact FDE Extent | Length | Routine |
| --- | --- | ---: | --- |
| `0x447fe90` | `0x447fe90..0x44810cf` | 4,671 B | `Clearinghouse::max_trade_sz_with_and_without_margin_table_sz` |
| `0x44859a0` | `0x44859a0..0x448678d` | 3,565 B | `Clearinghouse::apply_trade` |
| `0x3c0c8b0` | `0x3c0c8b0..0x3c0daee` | 4,670 B | `SpotClearinghouse::apply_trade` |

All 48 live helper FDEs executed by these three routines (51 total exact `.eh_frame` extents), 30
`.rela.dyn` `R_X86_64_RELATIVE` GOT bindings, 7 `.rodata` float/zero constants, 7 panic `Location`
records (`oracle.rs:433:18`, `position.rs:204:57`, `clearinghouse.rs:1537:109`,
`clearinghouse.rs:1545:110`, `perp_meta.rs:163:38`, `user_state.rs:89:60`, `qtys/mod.rs:847:1`),
and 20 call edges are statically verified on every run.

## Key `#115` Oracle & Close Semantics Verified

1. **Oracle Freshness & Non-Mark Words Ignored**:
   - Both `0x447fe90` and `0x44859a0` (`0x4472010`) read **only** `OracleRow + 0x20` (`mark_px`),
     ignoring all timestamp words (`+0x10..+0x1c`, `+0x30..+0x3c`, `+0x50..+0x5c`) and spot/external
     prices (`+0x00`, `+0x40`).
   - `0x3c0c8b0` (`SpotClearinghouse::apply_trade`) performs **zero** oracle reads and produces
     bit-identical settlement regardless of fresh, stale, zero, or negative oracle state.
2. **Missing, Zero, and Negative Oracle Prices**:
   - **Missing oracle row** (`local_idx >= oracle.len()`): panics at `oracle.rs:433:18` in both
     `0x447fe90` (`0x4481081`) and `0x4472010` (`0x4472b67`); in `0x44859a0`, the side-0 fee
     deduction (`0x42020f0`) mutates `cross_balance` **before** `0x4472010` traps on the missing
     oracle row.
   - **Zero oracle price (`mark_px == 0`)**:
     - `0x447fe90` triggers hardware `#DE` divide-by-zero when `tier.cap.is_some()` (`0x4480046`) or
       when `kind == Resting` (`0x4480c4a`) — **even when `reduce_only == true` or `privileged == true`**.
     - `0x447fe90` with `tier.cap.is_none()` and `kind == Match` does **not** fault and computes live
       sizes for Bid opens, Ask zero, Long exact full closes, Short close-and-flips, and Short
       underwater `losing_close`.
     - `0x44859a0` succeeds on `mark_px == 0`, using `min(price, 0) = 0` for isolated Long opens/flips
       and `max(price, 0) = price` for isolated Short opens/flips.
   - **Negative oracle price (`mark_px < 0`)**:
     - `0x448b800` (`Position::margin_summary`) panics at `position.rs:204:57` (`0x448b92f`) for any
       present cross position entry (even with `szi == 0`) and on `0x44859a0`'s pre-trade
       `available_margin` check.
     - `0x447fe90` returns `(0, 0)` cleanly for an isolated position with `tier.cap.is_none()` and
       `kind == Match`, and evaluates the unsigned cast `mark_px as u64 as f64` when no cross position
       entry exists.
3. **Partial Close, Full Close, Flip, and Underwater Closes (Cross & Isolated)**:
   - `0x447fe90` returns `(0, 0)` immediately at `0x44803cf` for an isolated position with
     `raw_usd + mark_px * szi < 0`; isolated positions enter `losing_close` only when mark equity is
     non-negative yet trade slippage + fee makes `close < 0`. Cross and isolated `losing_close` both
     branch on `available_margin(Maintenance) > 0` (`2 * first_tier` slope -> `avail_init / -slope_lev`)
     vs `<= 0` (`Backstop` `3 * first_tier` slope).
   - `0x44859a0` / `0x448bc30` releases proportional `raw_usd` on healthy isolated partial closes
     (`raw_usd + price * szi >= 0`), retains the entire deficit inside `raw_usd` with zero cross
     transfer on underwater isolated partial closes (`raw_usd + price * szi < 0`), sweeps remaining
     `raw_usd` into `cross_balance` on exact full close to zero or flip, clears `word20`/`word28`,
     updates `nonzero_count` / `active_users` / open-order leverage aggregates, and skips `recent_oi`
     on HIP-3 DEXes (`CH + 0x378 != 1<<63`).
   - `0x3c0c8b0` / `0x3d4e560` applies exact Bid base-scaling (`debit * 10^diff / price`) vs Ask
     quote-direct fees, preserves `entry_ntl` across fills and hold-underflow clamps (`0x6487478`),
     exits with zero writes on gross overflow or insufficient balance, enforces `0x3d4e450` class-2
     exemption, and applies `0x3d4e900` deployer fee shares (`rate <= 1.01`, `quote_halted` zeroing).
4. **Rust Implementation & Fix in `src/clearinghouse/`**:
   - Added `src/clearinghouse/src/oracle_close.rs` reconstructing `0x447fe90`, `0x44859a0`, and
     `0x3c0c8b0` byte-for-byte.
   - Clarified `SpotFillDeltaInput::is_bid` (`false = Bid / 0`, `true = Ask / 1` preserving `#115`
     `%cl` polarity for downstream `src/exchange`) and added unambiguous
     `SpotFillDeltaAccumulator::record_side_fill(&SpotSideFillInput)` returning all 4 `#115`
     `0x3d4e560` output words (`credited`, `credit_delta`, `debited`, `debit_delta`).
   - Added `src/clearinghouse/tests/oracle_close_emulation_115.rs` replaying every vector in
     `vectors.jsonl` byte-for-byte against `src/clearinghouse`.

## Verification Commands

```bash
# 1. Offline emulation + ELF & Rust mutation controls (empty diff vs offline.log)
python3 -Bu research/work-items/RE-007-i3916-oracle-close-emulation-115/verify.py --check \
  | diff -u research/work-items/RE-007-i3916-oracle-close-emulation-115/offline.log -

# 2. Confirm -O guard rejects disabled assertions (must exit non-zero)
python3 -OBu research/work-items/RE-007-i3916-oracle-close-emulation-115/verify.py --check

# 3. Verify packet manifest digests
(cd research/work-items/RE-007-i3916-oracle-close-emulation-115 && shasum -a 256 -c MANIFEST.sha256)

# 4. Run clearinghouse unit & differential tests (debug & release)
cargo test --manifest-path src/clearinghouse/Cargo.toml --offline --locked
cargo test --manifest-path src/clearinghouse/Cargo.toml --offline --locked --release
```
