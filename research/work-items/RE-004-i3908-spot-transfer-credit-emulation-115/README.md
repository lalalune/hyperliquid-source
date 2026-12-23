# RE-004 (`#3908`): Offline `#115` Emulation & Pure-Rust Reconstruction of Spot Token Transfer Credit Execution Body `0x2c01920..0x2c02dc9` (`5,289 B`, `1,088` insns)

- **Component ID**: `assets` (`RE-004`), part of issue [#3908](https://github.com/lalalune/hyperliquid-source/issues/3908).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `619f06ac4e4e66dc847fef76b4144156ce80cfb5`.
- **Execution safety**: Static ELF inspection (`tools/x86_115.py`, GNU `readelf -wf`, GNU `objdump`) and offline x86-64 interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE extents for `0x2c01920` and 34 native helpers verified against both `tools/x86_115.py` and GNU `readelf -wf`; sole direct `.text` `E8` caller at `0x2bfe736` inside `0x2bfd360..0x2c0045a`; 31 RELATIVE GOT slots, 10 `Location` records, and 7 `.rodata` anchors (including all 256 `f64` entries of `0x7cab68`); 49 native `#115`-emulated vectors (`vectors.jsonl`) achieving `1,028/1,028` (`100.0%`) reachable non-unwind instruction coverage in `0x2c01920` (`22` unwind landing-pad insns `0x2c02d7a..0x2c02dc9` + `38` provably dead/dominated insns).
  - **Inferences**: Rust type, field, and function names (`SpotTransferCreditRequest`, `SpotTransferCreditState`, `execute_spot_transfer_credit`, `SpotConversionBook`, etc.) describe observed `#115` binary semantics; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: stack unwinding through `0x2c02d7a..0x2c02dc9`, the external L2 orderbook IOC match engine behind `0x2bedf20` (modeled as the `SpotConversionBook` trait boundary), the L2 book bid/ask mid-price leaf `0x38d2790` (hooked at `0x64e9558`), `chain_mode >= 2` cryptographic tx-hash branches in `0x421dc00`, empty-map sub-branches not populated in this slice — outcome-token maps (`spot_meta+0x48/+0xe8` in `0x3c087b0`/`0x421b2e0`, `spot_ch+0x58/+0xa0/+0x130` in `0x3bf61d0`/`0x3c11570`, with `fixed_tick_tokens` modeling `spot_meta+0x48` while `outcomes` is empty) and write-only `holder_notes` (`exch+0x610`, `0x3c003c0` in `0x3bfa910`) — and byte-identity compilation. No gate change.

## Binary-Grounded Findings

1. **Exact Target & Closure (`35` `.eh_frame` FDEs verified against `tools/x86_115.py` and GNU `readelf -wf`)**:
   - `0x2c01920..0x2c02dc9` (`5,289 B`, `1,088` insns): spot token transfer credit execution body, called solely from `0x2bfd360` at `0x2bfe736`, writing `(fee_f64: f64, final_recipient: [u8; 20])` to `sret` (`[rdi+0x00..0x1c]`).
   - All domain helpers run natively from `#115` bytes (including `0x2bfd0c0`, `0x2c01570`, `0x2c03090`, `0x2c94f00`, `0x2891cb0`, `0x2892150`, `0x3d1a200`, `0x63efe40`, `0x4217e60`, `0x434f790`, `0x434f580`, `0x434f660`, `0x3c49360`, `0x3bf4b00`, `0x3bfa910`, `0x3bfac10`, `0x420bdc0`, `0x3bfc100`, `0x3bfa340`, `0x3bf4c30`, `0x3c00800`, `0x2a8a8e0`, `0x3fbb2a0`, `0x421b2e0`, `0x3c087b0`, `0x421dc00`, `0x3cd0da0`, `0x3f14f20`, `0x4556d70`, `0x45584b0`, `0x4716cc0`, `0x3bf61d0`, `0x3c11570`, `0x1560a40`, and `__udivti3` `0x63efec0`).
   - `verify.py` adds a 5-line local packet-only wrapper for `66 0F 12 /r` (`movlpd` at `0x2c02926`), keeping `tools/x86_115.py` unchanged.
2. **Two-Phase Execution & Activation-Fee Settlement**:
   - **Phase 1 (`0x2c01991..0x2c01b48`)** runs only when `route_mode == 2 && activation_fee_usdc_ntl != 0`: resolves `fee_px` from enabled `quote_token_to_status` (`status != 1`, unit price via `0x3c49360`) or `native_token == Some(token)` with non-zero `mark_px`; bounds `activation_fee_usdc_ntl <= 0x68db8bac710cb` (`(u64::MAX / 100) / 100`); converts `fee * 100` to `fee_wei` via `0x4217e60`; proceeds to Phase 2 iff `fee_wei <= amount_wei`.
   - **Phase 1 fallback (`0x2c01c04..0x2c02b83`)**: first attempts `0x3bfac10` (`try_escrow_pending` guarded by `0x420bdc0` bucketed rate limiter). If rejected, burns any pre-existing `[0xee; 20]` balance of `token` (`0x3bfc100`), credits `amount_wei` to `[0xee; 20]` and accrues `[0xee; 20]`'s record (`0x2a8a8e0`), scans `tokens[token].spot_pairs` for the first USDC-quoted pair (`quote_token == 0`), computes a 10% slippage IOC sell limit price (`0x2891cb0` + `0x2892150` + `0x3d1a200`, rounding up by 1 tick for sells), sizes `order_sz = min(div_ceil(fee * 100, limit_px), wei_to_sz_lots(amount_wei))`, dispatches `0x2bedf20`, and sweeps `[0xee; 20]`'s remaining `token` and `USDC` via `0x2bfd0c0` to `destination` if `usdc_after >= fee_usdc_wei` else `0x00..dead`. On success, burns `fee_usdc_wei` from `destination` (`0x3bfa340`), accrues `-(fee_usdc_wei / 100)`, releases pending balances (`0x2c01570`), emits `SpotTransfer` (`0x800000000000000f`) if `transfer_kind == 3 && usdc_total > fee_usdc_wei`, and emits `AccountActivationGas` (`0x8000000000000012`, returning `spent_token_wei / DECIMAL_DIVISORS[wei_decimals]` via `0x2c03090`).
   - **Phase 2 (`0x2c01b48..0x2c01fe5`, `0x2c02c16..0x2c02cbb`)**: marks `records[destination].mark = true` when `route_mode == 2 && mark_record_flag`, credits `amount_wei` (`0x3bfa910`), accrues `notional_delta` iff `transfer_kind > 2`, releases pending balances (`0x2c01570`), and if `route_mode == 2 && activation_fee != 0 && direct_fee_wei != 0`, holds/debits/burns `direct_fee_wei`, accrues `-capped_notional` (uncapped for `PURR` token `1` or name `"HYPE"`, else capped at `10^16`), and returns `0x2c03090` `fee_f64`.
3. **Reachable Instruction Completeness (`1,028 / 1,028` = `100.0%` in `0x2c01920`)**:
   - The `60` unvisited instructions in `0x2c01920..0x2c02dc9` are strictly the `22` unwind landing-pad instructions (`0x2c02d7a..0x2c02dc9`) plus `38` provably dead/dominated instructions verified explicitly by `verify.py`:
     - `0x2c01fbd..0x2c01fdc` (`6` insns): `Result::unwrap_failed` on `val > i64::MAX`, unreachable because `0x434f790` enforces `val < 0x028f5c28f5c28f5c < 2^63`.
     - `0x2c0219d`, `0x2c0255f` (`2` insns): B-tree loop fallthrough for unsigned search key `0 > all keys` in a non-empty node.
     - `0x2c02435..0x2c02438`, `0x2c02441..0x2c02448`, `0x2c02640..0x2c02642` (`6` insns): empty `[0xee; 20]` balance map / missing `req.token` after `0x2c02059` unconditionally credited `req.token` into `[0xee; 20]`.
     - `0x2c02bd7..0x2c02c11` (`10` insns) and `0x2c02cbc..0x2c02cfc` (`12` insns): 2nd and 3rd `0x64fd9a8` `LazyLock` cold-init blocks strictly dominated by `0x2c01cac -> 0x2c02b91`.
     - `0x2c02d6d..0x2c02d74` (`2` insns): `tokens.len == 0` panic strictly dominated by `0x2c02095` (`token < tokens.len`).

## Pure-Rust Integration

- New `#![forbid(unsafe_code)]` module `src/node115-assets/src/spot_transfer_credit.rs` (exported and re-exported in `src/node115-assets/src/lib.rs`, zero new external dependencies, zero existing manifests affected).
- New `#![forbid(unsafe_code)]` differential test suite `src/node115-assets/tests/spot_transfer_credit_emulation_115.rs`: zero-dependency JSONL parser cross-checking all `49` `#115`-emulated vectors (return value bits, final recipient, spot user balances, burned map, pending map, rate limiter state, user records, IOC sell call arguments, ledger events, overflow reports, and diverging errors).

## Reproduce & Verify

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115/verify.py --check | diff -u research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115/offline.log -
python3 -O research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
rustfmt --edition 2024 --check src/node115-assets/src/spot_transfer_credit.rs src/node115-assets/tests/spot_transfer_credit_emulation_115.rs
cargo test --manifest-path src/node115-assets/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-assets/Cargo.toml --offline --locked --release --test spot_transfer_credit_emulation_115
RUSTFLAGS="-C overflow-checks=on" cargo test --manifest-path src/node115-assets/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-assets/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/node115-assets/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf -wf`) | `35 / 35` verified (`0x2c01920..0x2c02dc9`, `5,289 B`, `1,088` insns) |
| Direct `.text` `E8` callers of `0x2c01920` | `1 / 1` (`0x2bfe736` in `0x2bfd360..0x2c0045a`) |
| RELATIVE GOT slots / Locations / `.rodata` | `31 / 31` slots, `10 / 10` Locations, `7 / 7` `.rodata` anchors |
| Emulated `#115` vectors | `49` (`46` ok, `3` diverge), `261,395` live steps, `49/49` `OUT` poison-independent (`0xA5`/`0x00`/`0xCC`) |
| `0x2c01920` instruction coverage | `1,028 / 1,028` reachable (`100.0%`), `1,028 / 1,088` total (`22` unwind, `38` proven-dead) |
| `vectors.jsonl` SHA-256 | `15f9af752c27fc90762a281081f765f55cbd9f4d3fe0edc4733c8a888ec5c675` |
| Surgical ELF mutants (GNU `objdump`-verified) | `16 / 16` KILLED (`objdump_verified=16/16`, `fault_kills=0`) |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `14 / 14` KILLED |
| Pure-Rust differential test (`spot_transfer_credit_emulation_115`) | `49 / 49` vectors PASS (debug & `--release`) |
