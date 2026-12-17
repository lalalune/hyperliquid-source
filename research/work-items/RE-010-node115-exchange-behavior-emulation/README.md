# RE-010 Node #115 Exchange (`l1/src/exchange/*`) Behavior Emulation & Differential Closure

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `exchange` (Issue #3919)

## Purpose (Closes Dec 11 `behavior` Gap for `exchange`)

The December 11 review rated `exchange` `behavior` `partially_supported` because `src/exchange` then had only 6 modules / 8 hand-derived integration tests with no live target-byte differential emulation, and 2 of the component crates ran 0 tests. Today:

1. **Live `#115` machine-code differential emulation (`emulate.py` + `vectors.tsv`, 222 vectors across 13 core FDEs / 6,593 B):**
   Runs pinned `#115` machine code inside `tools/x86_115.py` (never executing the captured binary; reading bytes after SHA-256 verification and executing real `#115` internal helpers `__udivti3` `0x63efec0` and `Time` helpers `0x16290d0`/`0x162a9a0` via `.rela.dyn` with zero arithmetic/business stubs), wired bit-for-bit into `src/exchange/tests/behavior_emulation_115.rs`:
   - `0x369ff10` (`BoleReserve::utilization_scaled`, 18 vectors)
   - `0x36a0040` (`BoleReserve::protocol_equity_and_solvency_check`, 14 vectors — solvent, insolvent `0x10`, overflow `0x03`, saturating cash/equity)
   - `0x36a08b0` (`BoleReserve::utilization_bps`, 18 vectors)
   - `0x36a09f0` (`BoleReserve::utilization_f64`, 18 vectors — exact `f64::to_bits()`)
   - `0x36a0b30` (`BoleReserve::yearly_borrow_rate_bps`, 16 vectors — kinked curve, boundaries, inverted segments)
   - `0x36a0d80` (`BoleReserve::yearly_borrow_rate_f64`, 16 vectors — exact `f64::to_bits()`)
   - `0x36a0fe0` (`BoleReserve::max_delta_wei_for_target_utilization`, 20 vectors — borrow & withdraw, `0x06` div-by-zero, `0x03` overflow)
   - `0x36a0200` (`BoleReserve::accrue_interest`, 12 vectors — identical-clock fast path, sub-ms slow path, backward clock, 0%/10%/100% fee, pending sweep, all 8 mutated reserve words)
   - `0x2c59360` (`StakeRequirement::disabled_cooldown_183d`, 20 vectors — exact 183-day `0xf14280` s strict-greater boundary `-1ns`/`==`/`+1ns`, 2024 leap year, 2025->2026 rollover)
   - `0x44811d0` (`SpotDeploy::scale_deploy_rate`, 22 vectors — **caught & fixed a real sign-inversion bug** in `src/exchange/src/spot_deploy.rs` where `jns+neg` `checked_abs` had been misread as `checked_neg`, aligning `src/exchange` bit-for-bit with `#115`)
   - `0x434f660` (`TokenScaling::scaled_mul_div`, 12 vectors — token-0 bypass, diffs `0..=19`, overflow fallback)
   - `0x434f790` (`TokenScaling::scaled_percent_div`, 18 vectors — floor/ceil, `PERCENT_DIV_BOUND`)
   - `0x4217e60` (`TokenScaling::scale_div_rounded`, 18 vectors — floor/ceil, `u128 -> u64` overflow)
2. **Full `src/exchange` differential & integration coverage (`232` offline Rust tests, `12,355` `#115`-interpreted TSV rows across `23` datasets):**
   Combines `behavior_emulation_115.tsv` (`222` rows) with the `22` existing `#115`-emulated `tools/x86_115.py` datasets (`12,133` rows covering `borrow_lend_step`, `oracle_refresh`, `liquidation_{plan,scan,step,trades,transfer}`, `liquidator_short`, `backstop_{account_values,order_size,orders,trading,withdrawals}`, `reserve_vote*`, `set_bole_*`) plus `funding*`, `validator_register`, `trading`, `spot_orders`, `placement`, `priority_debit`, `margin_acceptance`, `nonce_admission`, `outcome*`, `global_*`, `end_block`, `maintenance`, `aqav2`, `builder_fees`, and `stake_*`.
3. **Complete 18/18 crate offline build & test closure (`0` registry deps):**
   All `18/18` `exchange` `implementation_paths` crates build and pass clean empty-`CARGO_HOME` `cargo +1.95.0 test --offline --locked` (`327` passed, `0` failed across `17/18` crates; the sole 0-test entry `src/node115-exchange-outcome-deploy-limit` is an immutable manifest-pinned compiled-byte probe for `0x3c0a180`, whose outcome deploy-limit behavior is integrated and tested in `src/exchange/tests/outcome_deployer.rs` and `src/exchange/tests/outcome.rs`).

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-exchange-behavior-emulation/emulate.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_exchange_behavior_emulation_115 -v
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml
```
