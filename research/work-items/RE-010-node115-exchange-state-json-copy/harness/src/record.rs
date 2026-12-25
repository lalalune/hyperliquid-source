//! Generated from the field steps in the node code (key, offset, callee).
use super::*;
use serde::ser::SerializeStruct;
/// Stand-in with the keys and offsets that the node code shows; every field is one byte.
#[repr(C)]
pub struct Exchange {
    pub locus: Own<0>,
    _p0: [u8; 2975],
    pub bridge2: Own<5>,
    _p1: [u8; 487],
    pub c_staking: Own<7>,
    _p2: [u8; 863],
    pub scheduled_freeze_height: Plain<3>,
    _p3: [u8; 15],
    pub hlp_start_of_day_account_value: Plain<10>,
    _p4: [u8; 15],
    pub hyper_evm: Own<12>,
    _p5: [u8; 9943],
    pub partial_liquidation_cooldown: Plain<14>,
    _p6: [u8; 15],
    pub validator_l1_stream_tracker: Own<17>,
    _p7: [u8; 63],
    pub hil: Own<18>,
    _p8: [u8; 39],
    pub pt: Own<19>,
    _p9: [u8; 175],
    pub msc: Own<22>,
    _p10: [u8; 247],
    pub register_token_gas_auction: Plain<11>,
    _p11: [u8; 63],
    pub perp_deploy_gas_auction: Plain<11>,
    _p12: [u8; 63],
    pub spot_pair_deploy_gas_auction: Plain<11>,
    _p13: [u8; 63],
    pub perp_dexs: Seq<1>,
    _p14: [u8; 23],
    pub spot_books: Seq<2>,
    _p15: [u8; 23],
    pub agent_tracker: Own<3>,
    _p16: [u8; 359],
    pub sub_account_tracker: Own<4>,
    _p17: [u8; 143],
    pub spot_twap_tracker: Own<9>,
    _p18: [u8; 87],
    pub vtg: Own<13>,
    _p19: [u8; 55],
    pub oh: Plain<20>,
    _p20: [u8; 31],
    pub lhvt: Own<20>,
    _p21: [u8; 183],
    pub advt: Own<21>,
    _p22: [u8; 183],
    pub staking: Own<6>,
    _p23: [u8; 127],
    pub user_to_display_name: Plain<6>,
    _p24: [u8; 31],
    pub user_to_scheduled_cancel: Plain<7>,
    _p25: [u8; 31],
    pub hyperliquidity: Own<10>,
    _p26: [u8; 47],
    pub user_to_evm_state: Plain<12>,
    _p27: [u8; 31],
    pub multi_sig_tracker: Own<14>,
    _p28: [u8; 31],
    pub reserve_accumulators: Plain<13>,
    _p29: [u8; 31],
    pub validator_l1_vote_tracker: Own<15>,
    _p30: [u8; 71],
    pub staking_link_tracker: Plain<15>,
    _p31: [u8; 31],
    pub action_delayer: Own<16>,
    _p32: [u8; 119],
    pub user_to_evm_to_l1_wei_remaining: Plain<19>,
    _p33: [u8; 31],
    pub funding_distribute_guard: Plain<0>,
    _p34: [u8; 15],
    pub funding_update_guard: Plain<0>,
    _p35: [u8; 15],
    pub cancel_aggressive_orders_at_open_interest_cap_guard: Plain<0>,
    _p36: [u8; 15],
    pub book_empty_user_states_pruning_guard: Plain<0>,
    _p37: [u8; 15],
    pub begin_block_logic_guard: Plain<0>,
    _p38: [u8; 15],
    pub default_hip3_limits: Plain<16>,
    _p39: [u8; 47],
    pub hip3_stale_mark_px_guard: Plain<0>,
    _p40: [u8; 15],
    pub allowed_liquidators: Plain<1>,
    _p41: [u8; 23],
    pub funding_err_dur_guard: Own<8>,
    _p42: [u8; 31],
    pub max_order_distance_from_anchor: Plain<2>,
    _p43: [u8; 7],
    pub post_only_until_height: Plain<5>,
    _p44: [u8; 7],
    pub prune_agent_idx: Plain<5>,
    _p45: [u8; 7],
    pub max_hlp_withdraw_fraction_per_day: Plain<9>,
    _p46: [u8; 7],
    pub pvs: Own<11>,
    _p47: [u8; 15],
    pub disabled_precompiles: Plain<17>,
    _p48: [u8; 23],
    pub initial_usdc_evm_system_balance: Plain<18>,
    _p49: [u8; 7],
    pub pmn: Plain<5>,
    _p50: [u8; 23],
    pub last_hlp_cancel_time: Plain<4>,
    _p51: [u8; 11],
    pub post_only_until_time: Plain<4>,
    _p52: [u8; 11],
    pub lvt: Plain<4>,
    _p53: [u8; 11],
    pub spot_disabled: Plain<8>,
    pub evm_enabled: Plain<8>,
    pub hip3_no_cross: Plain<8>,
    pub dex_abstraction_enabled: Plain<8>,
    pub pmi: Plain<21>,
}
/// The calls that `derive(Serialize)` makes; the keys come in another order than the offsets.
impl Serialize for Exchange {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut z = s.serialize_struct("Exchange", 59)?;
        z.serialize_field("locus", &self.locus)?;
        z.serialize_field("perp_dexs", &self.perp_dexs)?;
        z.serialize_field("spot_books", &self.spot_books)?;
        z.serialize_field("agent_tracker", &self.agent_tracker)?;
        z.serialize_field("funding_distribute_guard", &self.funding_distribute_guard)?;
        z.serialize_field("funding_update_guard", &self.funding_update_guard)?;
        z.serialize_field("sub_account_tracker", &self.sub_account_tracker)?;
        z.serialize_field("allowed_liquidators", &self.allowed_liquidators)?;
        z.serialize_field("bridge2", &self.bridge2)?;
        z.serialize_field("staking", &self.staking)?;
        z.serialize_field("c_staking", &self.c_staking)?;
        z.serialize_field("funding_err_dur_guard", &self.funding_err_dur_guard)?;
        z.serialize_field("max_order_distance_from_anchor", &self.max_order_distance_from_anchor)?;
        z.serialize_field("scheduled_freeze_height", &self.scheduled_freeze_height)?;
        z.serialize_field("cancel_aggressive_orders_at_open_interest_cap_guard", &self.cancel_aggressive_orders_at_open_interest_cap_guard)?;
        z.serialize_field("last_hlp_cancel_time", &self.last_hlp_cancel_time)?;
        z.serialize_field("post_only_until_time", &self.post_only_until_time)?;
        z.serialize_field("post_only_until_height", &self.post_only_until_height)?;
        z.serialize_field("spot_twap_tracker", &self.spot_twap_tracker)?;
        z.serialize_field("user_to_display_name", &self.user_to_display_name)?;
        z.serialize_field("book_empty_user_states_pruning_guard", &self.book_empty_user_states_pruning_guard)?;
        z.serialize_field("user_to_scheduled_cancel", &self.user_to_scheduled_cancel)?;
        z.serialize_field("hyperliquidity", &self.hyperliquidity)?;
        z.serialize_field("spot_disabled", &self.spot_disabled)?;
        z.serialize_field("prune_agent_idx", &self.prune_agent_idx)?;
        z.serialize_field("max_hlp_withdraw_fraction_per_day", &self.max_hlp_withdraw_fraction_per_day)?;
        z.serialize_field("hlp_start_of_day_account_value", &self.hlp_start_of_day_account_value)?;
        z.serialize_field("pvs", &self.pvs)?;
        z.serialize_field("register_token_gas_auction", &self.register_token_gas_auction)?;
        z.serialize_field("perp_deploy_gas_auction", &self.perp_deploy_gas_auction)?;
        z.serialize_field("spot_pair_deploy_gas_auction", &self.spot_pair_deploy_gas_auction)?;
        z.serialize_field("hyper_evm", &self.hyper_evm)?;
        z.serialize_field("vtg", &self.vtg)?;
        z.serialize_field("begin_block_logic_guard", &self.begin_block_logic_guard)?;
        z.serialize_field("user_to_evm_state", &self.user_to_evm_state)?;
        z.serialize_field("multi_sig_tracker", &self.multi_sig_tracker)?;
        z.serialize_field("reserve_accumulators", &self.reserve_accumulators)?;
        z.serialize_field("partial_liquidation_cooldown", &self.partial_liquidation_cooldown)?;
        z.serialize_field("evm_enabled", &self.evm_enabled)?;
        z.serialize_field("validator_l1_vote_tracker", &self.validator_l1_vote_tracker)?;
        z.serialize_field("staking_link_tracker", &self.staking_link_tracker)?;
        z.serialize_field("action_delayer", &self.action_delayer)?;
        z.serialize_field("default_hip3_limits", &self.default_hip3_limits)?;
        z.serialize_field("hip3_stale_mark_px_guard", &self.hip3_stale_mark_px_guard)?;
        z.serialize_field("disabled_precompiles", &self.disabled_precompiles)?;
        z.serialize_field("lvt", &self.lvt)?;
        z.serialize_field("hip3_no_cross", &self.hip3_no_cross)?;
        z.serialize_field("initial_usdc_evm_system_balance", &self.initial_usdc_evm_system_balance)?;
        z.serialize_field("validator_l1_stream_tracker", &self.validator_l1_stream_tracker)?;
        z.serialize_field("user_to_evm_to_l1_wei_remaining", &self.user_to_evm_to_l1_wei_remaining)?;
        z.serialize_field("dex_abstraction_enabled", &self.dex_abstraction_enabled)?;
        z.serialize_field("hil", &self.hil)?;
        z.serialize_field("oh", &self.oh)?;
        z.serialize_field("pt", &self.pt)?;
        z.serialize_field("pmi", &self.pmi)?;
        z.serialize_field("pmn", &self.pmn)?;
        z.serialize_field("lhvt", &self.lhvt)?;
        z.serialize_field("advt", &self.advt)?;
        z.serialize_field("msc", &self.msc)?;
        z.end()
    }
}
/// Second uses of the field types that several records write.
#[derive(Serialize)]
pub struct Shared {
    pub f0: Plain<0>,
    pub f1: Plain<1>,
    pub f2: Plain<4>,
    pub f3: Plain<5>,
    pub f4: Plain<8>,
    pub f5: Plain<9>,
    pub f6: Plain<11>,
    pub f7: Plain<14>,
    pub f8: Plain<16>,
    pub f9: Plain<18>,
    pub f10: Plain<21>,
}
/// Second callers of the sequence writers.
pub fn sequences() { all::<Seq<1>>(); all::<Seq<2>>(); }
