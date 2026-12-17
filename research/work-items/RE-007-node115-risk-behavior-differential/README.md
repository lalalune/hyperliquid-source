# RE-007 Node #115 `risk` Live-Emulated Behavior Differential Suite

This packet executes pinned Linux x86-64 node #115 machine code inside the shared
offline x86-64 interpreter `tools/x86_115.py` (never executing the captured binary;
its bytes are read strictly as data after SHA-256 verification) and differentially
verifies the Rust `risk` reconstruction (`src/clearinghouse` + `src/node115-leverage-aggregate`)
against **240** live-emulated vectors across **13** core `#115` entrypoints (**22** distinct
`#115` FDEs executed live end-to-end, `41,807` emulated x86-64 instructions), plus **13**
in-memory `#115` instruction-mutation corruption controls (one per entrypoint).

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `risk` (Issue #3916 — Clearinghouses and risk)
- **Purpose:** Closes the Dec 11 `review.json` `behavior` gap (replacing self-derived test
  expectations with live `#115` machine-code differential execution across margin tables,
  leverage comparisons, 5-mode position margin summary, user-state cross totals / available
  margin / initial shortfall, oracle notional, backstop liquidation pro-rata allocation,
  spot genesis pre-check, and leverage aggregate updates), complementing the existing 4
  `RE-007` `x86_115.py` emulation packets (`RE-007-node115-margin-search-users`,
  `RE-007-node115-margin-table-id-apply`, `RE-007-node115-margin-table-snapshot-load`,
  `RE-007-node115-oi-state-emulation`).

## Emulated Node #115 Entrypoints (`vectors.tsv`, 240 vectors across 13 entrypoints / 22 live FDEs)

| # | Entrypoint | `#115` FDE | Size | Vectors | Verified Semantics |
| --- | --- | --- | ---: | ---: | --- |
| 1 | `MarginTable::first_tier` | `0x38b4e20..0x38b4f7a` | 346 B | 12 | Flat VecDeque (normal + wrapped heads) first tier & empty panic |
| 2 | `MarginTableStore::resolve` | `0x3c43150..0x3c432f4` | 420 B | 16 | Built-in `id < 50` vs custom lookup (live `0x4556c50`), `id=0`/missing panics |
| 3 | `MarginTable::maintenance_margin` | `0x38b54b0..0x38b55f3` | 323 B | 22 | Multi-tier lookup (live `0x3cd80d0`/`0x4550ee0`), boundaries, saturation, panics |
| 4 | `MarginTable::backstop_margin` | `0x38b5300..0x38b54a9` | 425 B | 22 | Exact 2/3 backstop margin across tiers (live `0x3cd80d0`), equality rounding, saturation |
| 5 | `MarginTable::compare_leverage` | `0x38b5600..0x38b5969` | 873 B | 14 | All 3 `LeverageRelation` outcomes (`0`/`1`/`2`) via live 4-fold chain (`0x37c0890`/`0x37c0bf0`/`0x37c0de0`/`0x37c1b60`) |
| 6 | `Position::margin_summary` | `0x448b800..0x448b967` | 359 B | 28 | All 5 `MarginRequirement` arms (`0..=4`) × Cross & Isolated calling live `0x3c43150`/`0x38b54b0`/`0x38b5300`, `i64::MIN*1`, sat & panics |
| 7 | `UserState::cross_margin_totals` | `0x3beb980..0x3bebd62` | 994 B | 16 | Cross-only (`all=0`) & all-position (`all=1`) folds calling live `0x448b800`, saturation & oracle OOB panics |
| 8 | `UserState::available_margin` | `0x3beb700..0x3beb972` | 626 B | 18 | Cross (`None`, live `0x3beb980`) & Isolated (`Some`, live `0x455cb20`/`0x448b800`), missing -> `0`, cross-in-`Some` unreachable panic |
| 9 | `UserState::initial_shortfall` | `0x3bebd70..0x3bec0f2` | 898 B | 22 | Cross + underwater/healthy isolated fold, `i64::MIN -> i64::MAX`, wrapped deque, saturation & panics |
| 10 | `Clearinghouse::oracle_notional` | `0x4485840..0x448599f` | 351 B | 16 | Wrapped VecDeque lookup (live `0x45547e0`), `i64::MIN*1`, overflow/neg-mark -> `None`, OOB panic |
| 11 | `Clearinghouse::backstop_liquidate_position_allocation` | `0x44dcf80..0x44dd1a4` | 548 B | 20 | Pro-rata allocation, `total_abs==0 -> None`, `2^63-1024` clamp boundary, saturating diff & remaining pool, panics |
| 12 | `SpotClearinghouse::validate_token_before_genesis` | `0x3bfa810..0x3bfa90d` | 253 B | 12 | Token OOB (`0xfa`), USDC (`0`) & existing genesis rejection (`"genesis already happened"`), valid tokens (live `0x45547e0`) |
| 13 | `Clearinghouse::leverage_aggregate_update` | `0x44831a0..0x44834f3` | 851 B | 22 | Unchanged no-op, directional opposite-side notional selection (`base` vs `min(N', C)`), two-step unsigned saturating aggregate delta |

## Negative Instruction-Mutation Corruption Controls (`13/13` rejected)

`emulate.py --self-test` patches 13 distinct `#115` machine-code bytes in-memory (one per
entrypoint: `resolve_builtin_limit_50_to_5`, `first_tier_add_8_to_0`,
`maint_margin_tag_cmp_1_to_9`, `backstop_margin_tag_cmp_1_to_9`,
`compare_lev_mixed_ret_2_to_1`, `pos_summary_neg_mark_js_to_jns`,
`cross_totals_iter_tag_2_to_9`, `avail_margin_isolated_tag_1_to_2`,
`shortfall_iso_cmp_jge_to_jl`, `oracle_notional_mod_10000_to_9999`,
`backstop_liq_zero_total_je_to_jne`, `spot_before_gen_oob_tag_fa_to_fb`,
`lev_agg_upd_same_lev_jne_to_je`) and verifies that EVERY patch alters emulated output.

## Rust Offline Differential Verification

`src/clearinghouse/tests/behavior_differential_115.rs` replays all **240/240** live-emulated
vectors directly against `clearinghouse` (both low-level byte-matched modules and high-level
`margin_user_state` / `position_risk` / `liquidation` / `spot_clearinghouse`) and
`node115-leverage-aggregate` under clean empty-`CARGO_HOME`
`cargo +1.95.0 test --offline --locked` with **0** `crates.io` registry entries.

## Reproduce & Verify

```sh
python3 research/work-items/RE-007-node115-risk-behavior-differential/emulate.py --self-test
python3 -m unittest tests.test_risk_behavior_differential_115 -v
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd research/work-items/RE-007-node115-risk-behavior-differential && sha256sum -c MANIFEST.sha256)
```
