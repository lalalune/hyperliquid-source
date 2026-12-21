# RE-008: Offline Node `#115` Emulation of Perp Order Batch Handler (`0x5561980`)

## Goal & Scope

Issue `#3919` — offline, zero-execution emulation of Linux x86-64 node `#115` perpetual order batch consumer `0x5561980` (`tools/x86_115.py`) across all four groupings dispatched via jump table `0x926b78` (`Na`, `P(bid)`, `NormalTpsl`, `PositionTpsl`), plus interleaved perpetual `modify` (`0x555d440`) and recursive `cancel` (`0x58e0280`), cross-checked bit-for-bit against `src/exchange` (`src/exchange/tests/order_batch_emulation_115.rs`).

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64 ELF, never executed)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Stub policy:** Only allocator/libc/OS plumbing (`alloc`/`realloc`/`free`, `memcpy`/`memmove`/`memset`/`memcmp`, `getrandom`, `clock_gettime`, overflow log sink `0x4524e40`, and 1-in-50 latency profiling sampler `0x1562120`). **Zero business-logic stubs.**

## Pinned Functions & Exact `.eh_frame` FDE Extents (`[start, end)`)

All 23 functions below plus jump table `0x926b78` (`0x55620e6, 0x556231d, 0x5562411, 0x55620e6`) are verified against `.eh_frame` on every `verify.py --check` run:

| Role | Entry | Half-open FDE `[start, end)` |
|---|---|---|
| Perp order batch consumer (`Na`/`P`/`NormalTpsl`/`PositionTpsl`) | `0x5561980` | `0x5561980..0x55650a3` |
| Batch preparation (`0x3bf0630`, rows, builder, priority, group admission) | `0x59308b0` | `0x59308b0..0x5931695` |
| Single perp row preparation (scale, halt, cloid, band, notional) | `0x517a670` | `0x517a670..0x517af4d` |
| Priority delay & order-type check (`0xb6`/`0xb7`/`0xb9`/`0xba`) | `0x3bf0630` | `0x3bf0630..0x3bf09b3` |
| Margin table acceptance (`0x52` rejection, protected vault path) | `0x447df40` | `0x447df40..0x447e7b7` |
| Margin table lookup (`id < 50` built-in vs `id >= 50` custom) | `0x3c43150` | `0x3c43150..0x3c432f4` |
| Ordinary/priority collector wrapper | `0x5b321f0` | `0x5b321f0..0x5b32346` |
| Ordinary/priority collector loop | `0x5862ea0` | `0x5862ea0..0x58636d2` |
| Placement gate (`+0xb60` attempts, `+0xb68` successes) | `0x55f7090` | `0x55f7090..0x55f77ba` |
| Placement account wrapper | `0x5593810` | `0x5593810..0x5593eb3` |
| Perp book dispatch | `0x559c760` | `0x559c760..0x559cb10` |
| Perp placement entry (limit match & trigger store) | `0x58fc770` | `0x58fc770..0x58fe4cb` |
| Perp matching engine | `0x5901dd0` | `0x5901dd0..0x5905ce9` |
| Perp maker step | `0x5911dd0` | `0x5911dd0..0x591273f` |
| Open-order cap check (`0x549531f` trigger vs limit cap) | `0x5495210` | `0x5495210..0x5495671` |
| Reply fill/resting summary (`0x5a22c10`) | `0x5a22c10` | `0x5a22c10..0x5a22ef0` |
| Resting priority debit check | `0x556c920` | `0x556c920..0x556ca9a` |
| Final priority HYPE staking debit | `0x5560d60` | `0x5560d60..0x5561369` |
| TP/SL parent-child linking | `0x58edb20` | `0x58edb20..0x58ee311` |
| TP/SL mutual peer linking | `0x58e48e0` | `0x58e48e0..0x58e4eb9` |
| Perp modify entry | `0x555d440` | `0x555d440..0x555f0c1` |
| Perp modify lookup | `0x58f9900` | `0x58f9900..0x58f9f88` |
| Recursive linked-order cancel | `0x58e0280` | `0x58e0280..0x58e06e0` |

## Scenarios Covered (12 Scenarios, 77 Ops: 54 Batches, 5 Modifies, 5 Cancels, 998,834 Instructions)

1. **Valid perp order batch placement (`valid_batch_placement` — 7 scenarios):**
   - `na_multi_rest_and_cloids`: multi-order `Na` batch (GTC + ALO + repeated CLOID overwrite).
   - `na_cross_partial_and_multi_level`: multi-level crossing sweep, volume-weighted average price bits, resting remainder, fee settlement, and leverage aggregate update.
   - `na_trigger_and_mixed_batch`: mixed limit + trigger orders in a single `Na` batch.
   - `priority_ioc_and_alo_debit`: `Grouping::P(bid)` IOC fill debit + IOC miss (`0xc8` reason `8`) + ALO resting priority debit (`priority_alo=true`) + priority ALO reduce-only rejection (`reason=26`).
   - `normal_tpsl_resting_fill_and_cancel`: resting parent + 2 trigger children (`waitingForFill`, `child_oids`, `parent_oid`, mutual `peer_oid`), child cancel unlinking parent & peer, recursive parent cancel removing remaining child, and counterparty fill clearing `parent_oid` on stored children while preserving `peer_oid`.
   - `normal_tpsl_filled_parent_and_partial_child_fail`: fully filled parent (`waitingForTrigger`, `parent_oid=None`), partially filled parent (`filled` + `waitingForFill` + parent/peer links), and partial child failure at `open_orders=998` (parent + child 0 succeed, child 1 rejected `reason=24`).
   - `position_tpsl_pair_cancel_and_rollback`: zero-size unspecified trigger pair (`waitingForTrigger`), peer cancel unlinking, and 2nd-order cap failure triggering rollback cancellation of order 0.
2. **Modify & cancel paths + partial batch failures (`modify_cancel_and_partial` — 2 scenarios):**
   - `batch_modify_cancel_lifecycle`: `0x5561980` batch placement followed by `0x555d440` modify by OID (`always=0`), wrong-owner (`0x3b`), wrong-side (`0x3c`), modify by CLOID (`always=1`) crossing a counterparty ask, failed modify replacement (`0x3d` reason `1`) leaving prior order removed, wrong-owner cancel (`0`), and live cancel (`2`).
   - `batch_partial_failures_ordering`: 5-row `Na` batch with interleaved success, margin failure (`reason=3`, consuming 2 OIDs), min-notional failure (`reason=1`), post-only cross (`reason=6` with bid/ask f64 bits), and opposite-side success preserving exact OID ordering.
3. **Failed risk checks / pre-trade margin / position / oracle / trigger cap (`failed_risk_checks` — 2 scenarios):**
   - `failed_margin_and_position_checks`: reduce-only with no position (`reason=5`), stale position `table_id=49` + insufficient initial margin rejecting non-reduce-only batch with `0x52 ("ABC")`, reduce-only batch skipping `0x447df40` and succeeding against built-in `table_id=49` (`0x3c43150`), then recovery updating `table_id` `49 -> 50`.
   - `failed_oracle_band_and_trigger_cap`: inner 4% match band rejection (`reason=19`), outer 25% prep band rejection (`0x63` with `25.0` f64 bits), privileged user `P` (`PRIVILEGED_OPEN_ORDER_ADDRESSES[0]`) at `open_orders=1000` accepted for limit order and rejected with `reason=24` for trigger order (accepted at `999`), and `normalTpsl` failing parent ALO cross without placing children.
4. **Boundary & error status preservation (`boundary_and_errors` — 1 scenario, 21 batches):**
   - Empty batch (`0x6e`), sentinel-only batch (`0x6e`), `0xb6`, `0xb7`, `0xba`, `0x196`, `0xb8`, `0xc8` reason `25`, `0x69`, `0x6a`, `0x62`, `0x84`, `0x85`, `0x19c`, `0x6c` (with `30_000_000.0` f64 bits), `0xc8` reason `0`, `0xc8` reason `9`, `0x75` (halted perp), `0x78` (pre-activation trading mode `0`), and pre-activation ALO acceptance.

## Genuine `#115` Rust Divergences Found & Fixed in `src/exchange/`

1. **Trigger open-order cap (`src/exchange/src/perp_trigger_store.rs`, `src/exchange/src/perp_match_entry.rs`):** On `#115`, `0x58fc9ba -> 0x5495210` checks `0x549531f: cmpb $0x2, 0x19(%rax); jne 0x54955d2`, rejecting all trigger orders (`order_type_tag != 2`) at `open_orders >= 1000` with `0xc8` reason `24`, bypassing the privileged 10,000 cap and volume cap (only `[0xff; 20]` bypasses at `0x54952c1`). `store_perp_trigger` previously called `allows_rest` (which wrongly accepted privileged non-reduce-only triggers at `>= 1000`) and lacked the `0x58fca42..0x58fca9a` trigger tick check (`reason=9`). Fixed via `OpenOrderState::allows_trigger_store` and `valid_tick`.
2. **TP/SL stored-child detachment on parent fill & recursive cancel (`src/exchange/src/perp_removal.rs`, `src/exchange/src/perp_batch.rs`):** On `#115`, filling a resting `normalTpsl` parent clears `parent_oid = None` on its stored trigger children in `open_orders.perp_stored` while preserving `peer_oid`, and `0x58e0280` recursively cancels linked stored children and unlinks parent/peer pointers across resting and stored orders. `RemovalPass` previously only updated `self.book`, leaving stale `parent_oid` links on stored children. Fixed by updating `open_orders.perp_stored` inside `RemovalPass` and implementing recursive `Exchange::cancel_perp_order`.
3. **Trigger orders in `Grouping::Na` batches & full `0x5561980` consumer (`src/exchange/src/perp_fill_priority.rs`, `src/exchange/src/perp_batch.rs`):** `execute_perp_batch` previously rejected any batch containing trigger rows (`row[9] != 2`) with `InvalidState` before validation, whereas `#115` `0x5561980` stores triggers and returns tag-1 resting replies. Fixed `execute_perp_batch` to route `PreparedType::Trigger` to `store_perp_trigger`, and added `Exchange::execute_perp_order_batch`, `pair_perp_tpsl_orders`, and `link_perp_tpsl_children`.
4. **Built-in simple margin tables `1 <= table_id < 50` (`src/exchange/src/perp_trade_limits.rs`, `src/exchange/src/perp_rest_risk.rs`):** On `#115`, `0x3c43150` (`cmpl $0x32, %edx`) resolves table IDs `1..50` to built-in single-tier tables (`max_leverage = id`, `lower_bound = 0`, `maintenance_deduction = 0`, `cap = None`), matching `clearinghouse::margin_user_state::BUILTIN_MARGIN_TABLE_ID_LIMIT`. `MarginState::tiers` and `perp_rest_risk` previously only consulted `trade_tiers` (`id >= 50`), failing with `InvalidLayout` on reduce-only orders against positions holding built-in table IDs (e.g. stale `table_id=49` after upgrading to table `50`) or on simple-leverage markets. Fixed `MarginState::tiers` and `perp_rest_risk` to resolve `1..50` natively.

## Mutation Controls (13 ELF + 9 Rust)

- **13 in-memory ELF mutants** patch live `#115` machine code bytes in `0x5561980`, `0x5495210`, `0x55f7090`, `0x555d440`, `0x58edb20`, `0x3bf0630`, and `0x3c43150`; every mutant must be killed by `verify.py --check`.
- **9 Rust mutants** mutate `src/exchange/src/{perp_trigger_store,perp_removal,perp_batch,perp_fill_priority,perp_trade_limits}.rs` one at a time, verify compilation and test failure (`rc == 101` and `"test result: FAILED."`), and verify SHA-256-exact restoration.

## Limits

- Single main-DEX perp asset `"ABC"` (`PerpAsset(0)`, `sz_decimals=2`, oracle `50_000`, `table_id=50`, `max_leverage=25`) with `Option<Builder>::None` and direct account class `0` (account-abstraction BLP/multi-DEX sweep paths and builder-fee splits are covered by separate `RE-010-*` packets).
- Trigger activation (`0x58f1c20`) and trailing stops (`0x5569000`) are covered by `RE-006-i3915-trigger-activation` and `RE-006-i3915-trailing-activation`.

## Reproduce

```bash
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -B research/work-items/RE-008-i3919-order-batch-emulation-115/verify.py --check | diff -u research/work-items/RE-008-i3919-order-batch-emulation-115/offline.log -
python3 -O -B research/work-items/RE-008-i3919-order-batch-emulation-115/verify.py --check  # must exit non-zero
(cd research/work-items/RE-008-i3919-order-batch-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/exchange/Cargo.toml --offline --locked --test order_batch_emulation_115
```
