//! Node #115 0x3c2e860: the `Exchange` a checkpoint reader returned becomes the live state. Every field moves over; only
//! `hyper_evm` is converted, by 0x434b9f0.
use super::*;
use exchange::*;
use std::collections::{BTreeSet, VecDeque};
/// Prepared database home, 0x30 bytes.
pub struct OwnedHome(pub [u64; 6]);
/// Stand-in with the size of the live HyperEVM state.
pub struct HyperEvmLive { rest: Vec<u64>, evm: HyperEvmStandIn, pad: [u64; 0x1b08 / 8] }
#[inline(never)]
fn restore_evm(e: HyperEvmStandIn, home: String, db: OwnedHome) -> HyperEvmLive {
    let mut v: Vec<u64> = std::fs::read(&home).unwrap().iter().map(|x| *x as u64).collect(); v.push(std::hint::black_box(&db).0[0]);
    let n = v.len() as u64; HyperEvmLive { rest: v, evm: e, pad: [n; 0x1b08 / 8] }
}
pub struct Live {
    pub locus: locus::Locus,
    pub perp_dexs: PerpDexs,
    pub spot_books: book::Books<book::SpotMarket>,
    pub agent_tracker: trackers::AgentTracker,
    pub funding_distribute_guard: BucketGuard,
    pub funding_update_guard: BucketGuard,
    pub sub_account_tracker: exch::SubAccountTracker,
    pub allowed_liquidators: BTreeSet<User>,
    pub bridge2: bridge::Bridge2,
    pub staking: staking::Staking,
    pub c_staking: CStaking,
    pub funding_err_dur_guard: small::ErrDurGuard,
    pub max_order_distance_from_anchor: f64,
    pub scheduled_freeze_height: Option<u64>,
    pub cancel_aggressive_orders_at_open_interest_cap_guard: BucketGuard,
    pub last_hlp_cancel_time: Time,
    pub post_only_until_time: Time,
    pub post_only_until_height: u64,
    pub spot_twap_tracker: book::TwapTracker<book::SpotMarket>,
    pub user_to_display_name: L1Map<User, String>,
    pub book_empty_user_states_pruning_guard: BucketGuard,
    pub user_to_scheduled_cancel: L1Map<User, ScheduledCancel>,
    pub hyperliquidity: misc::Hyperliquidity,
    pub spot_disabled: bool,
    pub prune_agent_idx: usize,
    pub max_hlp_withdraw_fraction_per_day: f64,
    pub hlp_start_of_day_account_value: Option<Ntl>,
    pub pvs: ParentVaultState,
    pub register_token_gas_auction: Option<small::GasAuction>,
    pub perp_deploy_gas_auction: Option<small::GasAuction>,
    pub spot_pair_deploy_gas_auction: Option<small::GasAuction>,
    pub hyper_evm: HyperEvmLive,
    pub vtg: VoteTracker<NoopHardQuorumPolicy, u64, u64, User, NoVoter, ()>,
    pub begin_block_logic_guard: BucketGuard,
    pub user_to_evm_state: L1Map<User, EvmUserState>,
    pub multi_sig_tracker: agents::MultiSigTracker,
    pub reserve_accumulators: ReserveAccumulators,
    pub partial_liquidation_cooldown: Option<Duration>,
    pub evm_enabled: bool,
    pub validator_l1_vote_tracker: ValidatorL1VoteTracker,
    pub staking_link_tracker: StakingLinkTracker,
    pub action_delayer: misc::ActionDelayer,
    pub default_hip3_limits: records::Hip3Limits,
    pub hip3_stale_mark_px_guard: BucketGuard,
    pub disabled_precompiles: OwnedSet<Precompile>,
    pub lvt: Time,
    pub hip3_no_cross: bool,
    pub initial_usdc_evm_system_balance: Wei,
    pub validator_l1_stream_tracker: oracle_hip3::ValidatorL1StreamTracker,
    pub user_to_evm_to_l1_wei_remaining: L1Map<User, Wei>,
    pub dex_abstraction_enabled: bool,
    pub hil: Hip3BackstopLiquidatorParams,
    pub oh: VecDeque<OhStandIn>,
    pub pt: PriorityTracker,
    pub pmi: Option<User>,
    pub pmn: u64,
    pub lhvt: HashSignatureTracker<L1Hash>,
    pub advt: HashSignatureTracker<AbciDigest>,
    pub msc: misc::ExchangeMisc,
    pub unread_4278: Option<Box<dyn std::any::Any + Send>>,
}
#[inline(never)]
pub fn restore(x: Exchange, home: String, db: OwnedHome) -> Live {
    let Exchange { funding_distribute_guard, funding_update_guard, unread_4278: early, perp_dexs, spot_books,
        agent_tracker, sub_account_tracker, allowed_liquidators, bridge2, staking, c_staking, funding_err_dur_guard,
        cancel_aggressive_orders_at_open_interest_cap_guard, last_hlp_cancel_time, post_only_until_time, spot_twap_tracker,
        user_to_display_name, book_empty_user_states_pruning_guard, user_to_scheduled_cancel, hyperliquidity,
        register_token_gas_auction, perp_deploy_gas_auction, spot_pair_deploy_gas_auction, hyper_evm, vtg,
        begin_block_logic_guard, user_to_evm_state, multi_sig_tracker, reserve_accumulators, validator_l1_vote_tracker,
        staking_link_tracker, action_delayer, default_hip3_limits, hip3_stale_mark_px_guard, disabled_precompiles, lvt,
        validator_l1_stream_tracker, user_to_evm_to_l1_wei_remaining, hil, oh, pt, pmi, lhvt, advt, msc,
        max_order_distance_from_anchor, scheduled_freeze_height, post_only_until_height, spot_disabled, prune_agent_idx,
        max_hlp_withdraw_fraction_per_day, hlp_start_of_day_account_value, pvs, partial_liquidation_cooldown, evm_enabled,
        hip3_no_cross, initial_usdc_evm_system_balance, dex_abstraction_enabled, pmn, locus, .. } = x;
    let unread_4278 = early;
    let hyper_evm = restore_evm(hyper_evm, home, db);
    Live { perp_dexs, spot_books, agent_tracker, funding_distribute_guard, funding_update_guard, sub_account_tracker,
        allowed_liquidators, bridge2, staking, c_staking, funding_err_dur_guard,
        cancel_aggressive_orders_at_open_interest_cap_guard, last_hlp_cancel_time, post_only_until_time, spot_twap_tracker,
        user_to_display_name, book_empty_user_states_pruning_guard, user_to_scheduled_cancel, hyperliquidity,
        register_token_gas_auction, perp_deploy_gas_auction, spot_pair_deploy_gas_auction, vtg, begin_block_logic_guard,
        user_to_evm_state, multi_sig_tracker, reserve_accumulators, validator_l1_vote_tracker, staking_link_tracker,
        action_delayer, default_hip3_limits, hip3_stale_mark_px_guard, disabled_precompiles, lvt, validator_l1_stream_tracker,
        user_to_evm_to_l1_wei_remaining, hil, oh, pt, pmi, lhvt, advt, msc, hyper_evm, max_order_distance_from_anchor,
        scheduled_freeze_height, post_only_until_height, spot_disabled, prune_agent_idx, max_hlp_withdraw_fraction_per_day,
        hlp_start_of_day_account_value, pvs, partial_liquidation_cooldown, evm_enabled, hip3_no_cross,
        initial_usdc_evm_system_balance, dex_abstraction_enabled, pmn, locus, unread_4278 }
}
#[inline(never)]
fn set_rows<T>(s: BTreeSet<T>) -> Vec<T> { s.into_iter().collect() }
/// The node reads these maps by value elsewhere.
fn rows(x: Exchange) {
    use std::hint::black_box as b;
    b(set_rows(x.allowed_liquidators)); b(x.user_to_evm_to_l1_wei_remaining.into_rows()); b(x.validator_l1_stream_tracker.risk_free_rate.v.into_rows());
    b(x.action_delayer.delayed_actions.into_rows()); b(x.action_delayer.user_to_n_delayed_actions.into_rows()); b(x.action_delayer.ldb.into_rows());
    b(x.staking_link_tracker.user_to_staking_link2.into_rows()); b(x.validator_l1_vote_tracker.at2.into_rows()); b(x.reserve_accumulators.0.into_rows());
    b(x.multi_sig_tracker.user_to_multi_sig_signers.into_rows());
}
pub fn run(b: &[u8]) {
    if let Ok(x) = rmp_serde::from_slice::<Exchange>(b) { std::hint::black_box(restore(x, String::from_utf8_lossy(b).into_owned(), OwnedHome([b.len() as u64; 6]))); }
    if let Ok(x) = rmp_serde::from_slice::<Exchange>(b) { rows(x); }
}
