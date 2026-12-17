//! Field names of the node #115 state record `Exchange`, in the order of its derived matcher.
//! The values are opaque here: the matcher depends only on the names and their order.
#![forbid(unsafe_code)]
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Exchange {
    pub locus: Opaque,
    pub perp_dexs: Opaque,
    pub spot_books: Opaque,
    pub agent_tracker: Opaque,
    pub funding_distribute_guard: Opaque,
    pub funding_update_guard: Opaque,
    pub sub_account_tracker: Opaque,
    pub allowed_liquidators: Opaque,
    pub bridge2: Opaque,
    pub staking: Opaque,
    pub c_staking: Opaque,
    pub funding_err_dur_guard: Opaque,
    pub max_order_distance_from_anchor: Opaque,
    pub scheduled_freeze_height: Opaque,
    pub cancel_aggressive_orders_at_open_interest_cap_guard: Opaque,
    pub last_hlp_cancel_time: Opaque,
    pub post_only_until_time: Opaque,
    pub post_only_until_height: Opaque,
    pub spot_twap_tracker: Opaque,
    pub user_to_display_name: Opaque,
    pub book_empty_user_states_pruning_guard: Opaque,
    pub user_to_scheduled_cancel: Opaque,
    pub hyperliquidity: Opaque,
    pub spot_disabled: Opaque,
    pub prune_agent_idx: Opaque,
    pub max_hlp_withdraw_fraction_per_day: Opaque,
    pub hlp_start_of_day_account_value: Opaque,
    pub pvs: Opaque,
    pub register_token_gas_auction: Opaque,
    pub perp_deploy_gas_auction: Opaque,
    pub spot_pair_deploy_gas_auction: Opaque,
    pub hyper_evm: Opaque,
    pub vtg: Opaque,
    pub begin_block_logic_guard: Opaque,
    pub user_to_evm_state: Opaque,
    pub multi_sig_tracker: Opaque,
    pub reserve_accumulators: Opaque,
    pub partial_liquidation_cooldown: Opaque,
    pub evm_enabled: Opaque,
    pub validator_l1_vote_tracker: Opaque,
    pub staking_link_tracker: Opaque,
    pub action_delayer: Opaque,
    #[serde(alias = "default_perp_dex_limits")]
    pub default_hip3_limits: Opaque,
    pub hip3_stale_mark_px_guard: Opaque,
    pub disabled_precompiles: Opaque,
    pub lvt: Opaque,
    #[serde(alias = "hip3_isolated_only")]
    pub hip3_no_cross: Opaque,
    pub initial_usdc_evm_system_balance: Opaque,
    pub validator_l1_stream_tracker: Opaque,
    pub user_to_evm_to_l1_wei_remaining: Opaque,
    pub dex_abstraction_enabled: Opaque,
    pub hil: Opaque,
    pub oh: Opaque,
    pub pt: Opaque,
    pub pmi: Opaque,
    pub pmn: Opaque,
    pub lhvt: Opaque,
    pub advt: Opaque,
    pub msc: Opaque,
}

#[derive(Deserialize)]
pub struct Opaque(pub u64);

pub fn from_rmp(b: &[u8]) -> Result<Exchange, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn from_json(b: &[u8]) -> Result<Exchange, serde_json::Error> {
    serde_json::from_slice(b)
}
