# RE-010 — Top-level Exchange state serde field-name dispatcher at `0x2ba84b0`

**0/10724 differing bytes** on Linux x86-64 node #115 after placing 4
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 16/10724 bytes before placement.
The contiguous jump-table block at `0x608ebc` (`0x608ebc` (50 slots, len 2..=51); `0x608f84` (15 slots, len-3/inner subtable 1); `0x608fc0` (18 slots, inner subtable 2); `0x609008` (18 slots, inner subtable 3)) matches
**0/404 differing bytes** across all 101 slots after
placement. The [offline log](offline.log) records 7 passing Rust
tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and its jump table(s).
Rust names and types are inferred. The opaque alternative models an indirect
return; this function only writes the two bytes of `Parsed`.

## Behavior and evidence

| Inferred `Field` | Accepted name(s) | Result bytes at +0, +1 |
| --- | --- | --- |
| `Locus` | `locus` | 9, 0 |
| `PerpDexs` | `perp_dexs` | 9, 1 |
| `SpotBooks` | `spot_books` | 9, 2 |
| `AgentTracker` | `agent_tracker` | 9, 3 |
| `FundingDistributeGuard` | `funding_distribute_guard` | 9, 4 |
| `FundingUpdateGuard` | `funding_update_guard` | 9, 5 |
| `SubAccountTracker` | `sub_account_tracker` | 9, 6 |
| `AllowedLiquidators` | `allowed_liquidators` | 9, 7 |
| `Bridge2` | `bridge2` | 9, 8 |
| `Staking` | `staking` | 9, 9 |
| `CStaking` | `c_staking` | 9, 10 |
| `FundingErrDurGuard` | `funding_err_dur_guard` | 9, 11 |
| `MaxOrderDistanceFromAnchor` | `max_order_distance_from_anchor` | 9, 12 |
| `ScheduledFreezeHeight` | `scheduled_freeze_height` | 9, 13 |
| `CancelAggressiveOrdersAtOpenInterestCapGuard` | `cancel_aggressive_orders_at_open_interest_cap_guard` | 9, 14 |
| `LastHlpCancelTime` | `last_hlp_cancel_time` | 9, 15 |
| `PostOnlyUntilTime` | `post_only_until_time` | 9, 16 |
| `PostOnlyUntilHeight` | `post_only_until_height` | 9, 17 |
| `SpotTwapTracker` | `spot_twap_tracker` | 9, 18 |
| `UserToDisplayName` | `user_to_display_name` | 9, 19 |
| `BookEmptyUserStatesPruningGuard` | `book_empty_user_states_pruning_guard` | 9, 20 |
| `UserToScheduledCancel` | `user_to_scheduled_cancel` | 9, 21 |
| `Hyperliquidity` | `hyperliquidity` | 9, 22 |
| `SpotDisabled` | `spot_disabled` | 9, 23 |
| `PruneAgentIdx` | `prune_agent_idx` | 9, 24 |
| `MaxHlpWithdrawFractionPerDay` | `max_hlp_withdraw_fraction_per_day` | 9, 25 |
| `HlpStartOfDayAccountValue` | `hlp_start_of_day_account_value` | 9, 26 |
| `Pvs` | `pvs` | 9, 27 |
| `RegisterTokenGasAuction` | `register_token_gas_auction` | 9, 28 |
| `PerpDeployGasAuction` | `perp_deploy_gas_auction` | 9, 29 |
| `SpotPairDeployGasAuction` | `spot_pair_deploy_gas_auction` | 9, 30 |
| `HyperEvm` | `hyper_evm` | 9, 31 |
| `Vtg` | `vtg` | 9, 32 |
| `BeginBlockLogicGuard` | `begin_block_logic_guard` | 9, 33 |
| `UserToEvmState` | `user_to_evm_state` | 9, 34 |
| `MultiSigTracker` | `multi_sig_tracker` | 9, 35 |
| `ReserveAccumulators` | `reserve_accumulators` | 9, 36 |
| `PartialLiquidationCooldown` | `partial_liquidation_cooldown` | 9, 37 |
| `EvmEnabled` | `evm_enabled` | 9, 38 |
| `ValidatorL1VoteTracker` | `validator_l1_vote_tracker` | 9, 39 |
| `StakingLinkTracker` | `staking_link_tracker` | 9, 40 |
| `ActionDelayer` | `action_delayer` | 9, 41 |
| `DefaultHip3Limits` | `default_hip3_limits`, `default_perp_dex_limits` | 9, 42 |
| `Hip3StaleMarkPxGuard` | `hip3_stale_mark_px_guard` | 9, 43 |
| `DisabledPrecompiles` | `disabled_precompiles` | 9, 44 |
| `Lvt` | `lvt` | 9, 45 |
| `Hip3IsolatedOnly` | `hip3_isolated_only`, `hip3_no_cross` | 9, 46 |
| `InitialUsdcEvmSystemBalance` | `initial_usdc_evm_system_balance` | 9, 47 |
| `ValidatorL1StreamTracker` | `validator_l1_stream_tracker` | 9, 48 |
| `UserToEvmToL1WeiRemaining` | `user_to_evm_to_l1_wei_remaining` | 9, 49 |
| `DexAbstractionEnabled` | `dex_abstraction_enabled` | 9, 50 |
| `Hil` | `hil` | 9, 51 |
| `Oh` | `oh` | 9, 52 |
| `Pt` | `pt` | 9, 53 |
| `Pmi` | `pmi` | 9, 54 |
| `Pmn` | `pmn` | 9, 55 |
| `Lhvt` | `lhvt` | 9, 56 |
| `Advt` | `advt` | 9, 57 |
| `Msc` | `msc` | 9, 58 |
| `Ignore` (default) | any other input | 9, 59 |

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x4972c` to
`.eh_frame+0xdb780`. The FDE covers `[0x2ba84b0, 0x2baae94)`,
matching the 24-byte `zR` CIE with empty augmentation (no LSDA, no
`.gcc_except_table`).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x10 | `.rodata.target_fn` | -4 | `0x608ebc` |
| `.text.target_fn` +0x9b9 | `.rodata.target_fn` | 196 | `0x608ebc` |
| `.text.target_fn` +0xc76 | `.rodata.target_fn` | 328 | `0x608ebc` |
| `.text.target_fn` +0xecd | `.rodata.target_fn` | 256 | `0x608ebc` |
| `.rodata.target_fn` +4i (i = 0..100) | `.text.target_fn` | subtable target + 4i | `0x2ba84b0` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2ba84b0` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `63432b11b42f6ac4fd678efbb6ffc101c253f14f0af618a4f7f721488cf2d020` |
| Target and placed function | `f90087b092d5bc31b5a1805daf05c9a62387f5ac292e718d7578961527d75ec7` |
| Target and placed jump table(s) | `1a0a3af69116626411edec8dd5077364d8c84a5acc7aa5f98aaf16e4d9061678` |

## Offline reproduction

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
