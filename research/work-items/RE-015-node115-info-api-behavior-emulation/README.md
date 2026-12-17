# RE-015 Node #115 `info-api` Live Differential Emulation (`behavior` Gate)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `info-api` (`info_server/*`, Issue #3921)
- **Claim status:** Live offline machine-code interpretation via `tools/x86_115.py` (the captured binary is never executed; its bytes are authenticated by SHA-256 and read as data) across **13 distinct `#115` FDEs** producing **130 differential vectors** replayed byte-for-byte in `src/info-api/tests/behavior_emulation_115.rs`, with **8/8 single-byte code-mutation controls rejected**. Supports the `info-api` `behavior` gate (`mapped` and `built` already approved; `identity` remains `false`).

## Emulated `#115` Entrypoints (13 FDEs · 130 Vectors)

| # | FDE | Size | Function / Subsystem | Vectors |
| ---: | --- | ---: | --- | ---: |
| 1 | `0x2744200` | 2,554 B | `InfoRequest::deserialize` `visit_str` (all 55 wire names `0..=54` + 15 invalid/case/whitespace rejects) | 70 |
| 2 | `0x2979780` | 121 B | `FutureResumeState` guard (Initial `0 -> 1`, Completed panic, Panicked panic) | 3 |
| 3 | `0x2f170f0` | 284 B | `OutcomeDeployerLimits::serialize` (`nDailyOutcomesRemaining`, `nActiveOutcomesRemaining`, up to `u64::MAX`) | 6 |
| 4 | `0x2f181c0` | 283 B | `UserStarDexState::serialize` (all 4 `(isReduceOnly, isBackstopLiquidatorDepositAllowed)` combos) | 4 |
| 5 | `0x2f15560` | 214 B | `PerpDexStatus::serialize` (`totalNetDeposit` decimal formatting incl. `-0.0 -> "0.0"`) | 5 |
| 6 | `0x2ed62e0` | 335 B | `UserRateLimit::serialize` (`cumVlm`, `nRequestsUsed`, `nRequestsCap`, `nRequestsSurplus`) | 5 |
| 7 | `0x2ed8270` | 335 B | `DelegatorSummary::serialize` (`delegated`, `undelegated`, `totalPendingWithdrawal`, `nPendingWithdrawals`) | 5 |
| 8 | `0x2f061b0` | 573 B | `ActiveLeverage::serialize` (internally tagged `cross` and `isolated` with `rawUsd`) | 6 |
| 9 | `0x2ed73c0` | 594 B | `StakingLinkStatus::serialize` (`requested`, `tradingUser`, `stakingUser` × 20-byte addresses incl. leading zeros) | 6 |
| 10 | `0x2f052a0` | 402 B | `AssetAnnotation::serialize` (all 4 `skip_serializing_if` combos for `Option<String>` niche `0x8000000000000000` + `Vec::is_empty` + JSON escaping) | 6 |
| 11 | `0x2f05440` | 360 B | `ConciseAnnotation::serialize` (all 4 `skip_serializing_if` combos + JSON escaping) | 6 |
| 12 | `0x2f05cc0` | 381 B | `DeployAuctionStatus::serialize` (all 4 `Option<f64>` combos for `currentGas` / `endGas`) | 4 |
| 13 | `0x2f13a70` | 284 B | `MarginTier::serialize` (`lowerBound`, `maxLeverage`) | 4 |

Complemented by existing `#115` emulated/grounded integration suites in `src/info-api/tests/` (`vault_summaries.rs` 9 tests, `builder_approvals.rs` 4 tests, `extended_variants_and_router.rs` 3 tests, `handler_and_variants.rs` 9 tests, `integration.rs` 7 tests, `spot_state.rs` 3 tests) and 57 unit tests = **93/93 tests PASS** under empty `CARGO_HOME` with 0 `crates.io` deps.

## Negative Corruption Controls (8/8 Rejected)

`emulate.py --self-test` mutates 1 byte in each of 8 distinct `#115` `.text` addresses (`0x2744230`, `0x2979789`, `0x2f17134`, `0x2f18204`, `0x2ed6324`, `0x2f05368`, `0x2f05d35`, `0x2f13ab3`) and asserts that every single mutation alters the emulated output or traps.

## Reproduce & Verify

```sh
(cd research/work-items/RE-015-node115-info-api-behavior-emulation && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-015-node115-info-api-behavior-emulation/emulate.py --self-test
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
python3 -m unittest tests.test_info_api_behavior_emulation_115 -v
```
