//! `Exchange`, the node's state root: 59 elements in serde order (`struct Exchange with 59 elements`), field names
//! from RE-008-abci-state-fields-115, element kinds from `research/work-items/RE-008-fam-a-order-decoders/state-fields`.
//! Types come from this crate (shared with RE-008-alt-state-type-decoders and RE-002-node115-serde-family-b) and from
//! `misc.rs` (family B). Types marked "stand-in" have the size and niche the layout needs and nothing else is claimed.
use super::*;
use std::collections::{BTreeSet, VecDeque};

/// The node drops each element with `drop_in_place::<trackers::PerpDex>` (0x3d90a50).
#[derive(Clone)] pub struct PerpDexs(pub Vec<trackers::PerpDex>);
/// Field names from RE-002-node115-elf-json-struct-readers (`first.rs`, at 0x1f64650): two u64 values.
#[derive(Clone)] pub struct ParentVaultState { pub mptc: u64, pub ptc: u64 }
/// Field name from RE-002-node115-elf-rmp-struct-readers (`list.rs`, at 0x1f175c0): a map with 41-byte rows.
#[derive(Clone)] pub struct StakingLinkTracker { pub user_to_staking_link2: L1Map<User, small::StakingLink> }
#[derive(Clone)] pub struct ReserveAccumulators(pub L1Map<u64, records::ReserveAccumulator>);
/// Stand-in for `HyperEvm`: the Exchange map reader 0x1850600 copies the value of the `HyperEvm` reader 0x18d0d90
/// into the result with one 0xbb8-byte copy (+0x1108), the size of the `HyperEvm` of RE-008-alt-state-type-decoders
/// (`harness/evm`, a crate whose dependency versions conflict with this one). The leading `Option<u64>` gives it a
/// widened-tag niche (as that type's `mrb`), the maps and vectors give it an out-of-line drop like 0x18a8830.
#[derive(Clone)] pub struct HyperEvmStandIn {
    pub o: Option<u64>, pub a: L1Map<u64, String>, pub b: L1Map<u64, String>, pub c: Vec<String>, pub d: VecDeque<String>,
    pub pad: PadB30,
}
#[derive(Clone)] pub struct PadB30(pub [u64; 0xb30 / 8]);
#[derive(Clone)] pub struct ValidatorHardPolicy { pub q: f64, pub i: f64 }
#[derive(Clone)] pub struct L1VoteStakes { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }
#[derive(Clone)] pub struct ActionTracker { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: L1VoteStakes }
/// RE-008-alt-state-type-decoders `votes.rs`; the key stands in for the vote action.
#[derive(Clone)] pub struct ValidatorL1VoteTracker {
    pub prune_bucket_guard: BucketGuard, pub at2: L1Map<crate::action::ValidatorL1VoteAction, ActionTracker>, pub active: bool, pub hc: ValidatorHardPolicy,
}
/// RE-002-node115-serde-family-b `exch.rs`: `gpc` and `prp` are plain values, not options (an option
/// for `gpc` would move every later field by 8 bytes).
#[derive(Clone)] pub struct PriorityTracker {
    pub gpa: Option<exch::GossipPriorityGasAuctions>, pub gpc: GossipPriorityParams, pub pgp: exch::SeqMap<User, exch::PriorityGasPaid>,
    pub prp: PriorityRateDelayParams, pub mdb: Wei,
}
#[derive(Clone)] pub struct GossipPriorityParams { pub gm: u64 }
#[allow(non_snake_case)] #[derive(Clone)] pub struct PriorityRateDelayParams { pub d: Duration, pub D: Duration, pub r: f64, pub b: Option<Duration>, pub a: bool, pub A: Option<Duration> }
/// Field names from RE-002-node115-elf-rmp-struct-readers (`list.rs`, at 0x1f16c30 and 0x1f5a4b0).
#[allow(non_snake_case)] #[derive(Clone)] pub struct EvmUserState { pub g: u64, pub t: usize, pub b: bool, pub T: Time }
#[derive(Clone)] pub struct ScheduledCancel { pub t: Option<Time>, pub n: usize }
/// Stand-in element of `oh`: the node drops `oh` with 0x1d9e0f0, a deque of 40-byte elements that free a vector of
/// 96-byte items stored at +0x10 of each element.
#[derive(Clone)] pub struct OhStandIn { pub a: Option<u64>, pub v: Vec<[u64; 12]> }
/// RE-002-node115-serde-family-b `exch.rs`.
#[derive(Clone)] pub struct Hip3BackstopLiquidatorParams { pub mode: LiquidatorMode, pub half_life: Option<Duration>, pub max_slippage: f64, pub max_n_depositors: u64 }
#[derive(Clone)] pub enum LiquidatorMode { Enable, Exclude, Disable }

#[derive(Clone)]
pub struct Exchange {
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
    pub hyper_evm: HyperEvmStandIn,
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
    pub disabled_precompiles: BTreeSet<Address>,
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
    /// Not read by the decoders: 16 bytes without a niche, of which the map reader writes only the first word (0) as
    /// the default. A cell around an option has that shape; which one is not known.
    pub unread_4278: std::cell::OnceCell<u64>,
}
mod sizes {
    use super::*;
    use std::mem::offset_of;
    /// The offsets below are the abci hash builder's (RE-008-abci-state-fields-115). Its value holds 0x1b20 more bytes
    /// in the `hyper_evm` range (0x26d8 there, 0xbb8 in the value the readers build), so every field placed after
    /// `hyper_evm` is 0x1b20 lower in the deserialized `Exchange`; the map reader 0x1850600 stores them there.
    const fn read(o: usize) -> usize { if o >= 0x37e0 { o - 0x1b20 } else { o } }
    macro_rules! at { ($($f:ident $o:literal),* $(,)?) => { $(const _: [(); read($o)] = [(); offset_of!(Exchange, $f)];)* } }
    const _: [(); 0xbb8] = [(); std::mem::size_of::<HyperEvmStandIn>()];
    /// `pmi` (an optional 20-byte address at +0x2790) ends at 0x27a5 in the map reader's stores.
    const _: [(); 0x27a8] = [(); std::mem::size_of::<Exchange>()];
    at!(locus 0x0, bridge2 0xba0, c_staking 0xd88, scheduled_freeze_height 0x10e8, hlp_start_of_day_account_value 0x10f8,
        hyper_evm 0x1108, partial_liquidation_cooldown 0x37e0, validator_l1_stream_tracker 0x37f0, hil 0x3830, pt 0x3858,
        msc 0x3908, register_token_gas_auction 0x3a00, perp_deploy_gas_auction 0x3a40, spot_pair_deploy_gas_auction 0x3a80,
        perp_dexs 0x3ac0, spot_books 0x3ad8, agent_tracker 0x3af0, sub_account_tracker 0x3c58, spot_twap_tracker 0x3ce8,
        vtg 0x3d40, oh 0x3d78, lhvt 0x3d98, advt 0x3e50, staking 0x3f08, user_to_display_name 0x3f88,
        user_to_scheduled_cancel 0x3fa8, hyperliquidity 0x3fc8, user_to_evm_state 0x3ff8, multi_sig_tracker 0x4018,
        reserve_accumulators 0x4038, validator_l1_vote_tracker 0x4058, staking_link_tracker 0x40a0, action_delayer 0x40c0,
        user_to_evm_to_l1_wei_remaining 0x4138, funding_distribute_guard 0x4158, funding_update_guard 0x4168,
        cancel_aggressive_orders_at_open_interest_cap_guard 0x4178, book_empty_user_states_pruning_guard 0x4188,
        begin_block_logic_guard 0x4198, default_hip3_limits 0x41a8, hip3_stale_mark_px_guard 0x41d8,
        allowed_liquidators 0x41e8, funding_err_dur_guard 0x4200, max_order_distance_from_anchor 0x4220,
        post_only_until_height 0x4228, prune_agent_idx 0x4230, max_hlp_withdraw_fraction_per_day 0x4238, pvs 0x4240,
        disabled_precompiles 0x4250, initial_usdc_evm_system_balance 0x4268, pmn 0x4270, unread_4278 0x4278,
        last_hlp_cancel_time 0x4288, post_only_until_time 0x4294, lvt 0x42a0, spot_disabled 0x42ac, evm_enabled 0x42ad,
        hip3_no_cross 0x42ae, dex_abstraction_enabled 0x42af, pmi 0x42b0);
}
