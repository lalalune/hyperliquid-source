//! `Exchange`, the node's state root: 59 elements in serde order (`struct Exchange with 59 elements`), field names
//! from RE-008-abci-state-fields-115, element kinds from `research/work-items/RE-008-fam-a-order-decoders/state-fields`.
//! Types come from this crate (shared with RE-008-alt-state-type-decoders and RE-002-node115-serde-family-b) and from
//! `misc.rs` (family B). Types marked "stand-in" have the size and niche the layout needs and nothing else is claimed.
use super::*;
use std::collections::{BTreeSet, VecDeque};

/// The node drops each element with `drop_in_place::<trackers::PerpDex>` (0x3d90a50).
#[derive(De)] pub struct PerpDexs(pub Vec<trackers::PerpDex>);
/// Field names from RE-002-node115-elf-json-struct-readers (`first.rs`, at 0x1f64650): two u64 values.
#[derive(De)] pub struct ParentVaultState { pub mptc: u64, pub ptc: u64 }
/// Field name from RE-002-node115-elf-rmp-struct-readers (`list.rs`, at 0x1f175c0): a map with 41-byte rows. The
/// 21-byte value type is a stand-in.
#[derive(De)] pub struct StakingLinkTracker { #[serde(default)] pub user_to_staking_link2: L1Map<User, StakingLinkStandIn> }
#[derive(De)] pub struct StakingLinkStandIn { pub user: User, pub flag: bool }
#[derive(De)] pub struct ReserveAccumulators(pub L1Map<u64, records::ReserveAccumulator>);
/// Stand-in: the HyperEVM state is 0x26d8 bytes (offset gap); RE-008-alt-state-type-decoders defines it in a crate
/// whose dependency versions conflict with this one. The leading `Option<u64>` gives it a widened-tag niche.
#[derive(De)] pub struct HyperEvmStandIn { pub o: Option<u64>, pub rest: Vec<u64>, #[serde(skip)] pub pad: Pad26b0 }
pub struct Pad26b0(pub [u64; 0x26b0 / 8]);
impl Default for Pad26b0 { fn default() -> Self { Pad26b0([0; 0x26b0 / 8]) } }
#[derive(De)] pub struct ValidatorHardPolicy { pub q: f64, pub i: f64 }
#[derive(De)] pub struct L1VoteStakes { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }
#[derive(De)] pub struct ActionTracker { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: L1VoteStakes }
/// RE-008-alt-state-type-decoders `votes.rs`; the key is a stand-in because this crate's vote action is not `Ord`.
#[derive(De)] pub struct ValidatorL1VoteTracker {
    pub prune_bucket_guard: BucketGuard, #[serde(default)] pub at2: L1Map<u64, ActionTracker>, pub active: bool, pub hc: ValidatorHardPolicy,
}
/// RE-002-node115-serde-family-b `exch.rs`: `gpc` and `prp` are plain values with defaults, not options. This
/// crate's `exch::PriorityTracker` (an option for `gpc`) is 8 bytes larger and moves every later field (checked).
#[derive(De)] pub struct PriorityTracker {
    pub gpa: Option<exch::GossipPriorityGasAuctions>, #[serde(default)] pub gpc: GossipPriorityParams, #[serde(default)] pub pgp: exch::SeqMap<User, exch::PriorityGasPaid>,
    #[serde(default)] pub prp: PriorityRateDelayParams, #[serde(default)] pub mdb: Wei,
}
#[derive(De)] pub struct GossipPriorityParams { pub gm: u64 }
impl Default for GossipPriorityParams { fn default() -> Self { Self { gm: 5 } } }
#[allow(non_snake_case)] #[derive(De)] pub struct PriorityRateDelayParams { pub d: Duration, pub D: Duration, pub r: f64, #[serde(default)] pub b: Option<Duration>, #[serde(default)] pub a: bool, #[serde(default)] pub A: Option<Duration> }
impl Default for PriorityRateDelayParams { fn default() -> Self { Self { d: Duration(0.01), D: Duration(0.4), r: 0.0008, b: None, a: false, A: None } } }
/// Field names from RE-002-node115-elf-rmp-struct-readers (`list.rs`, at 0x1f16c30 and 0x1f5a4b0).
#[allow(non_snake_case)] #[derive(De)] pub struct EvmUserState { #[serde(default)] pub g: u64, #[serde(default)] pub t: usize, #[serde(default)] pub b: bool, #[serde(default)] pub T: Time }
#[derive(De)] pub struct ScheduledCancel { #[serde(default)] pub t: Option<Time>, #[serde(default)] pub n: usize }
/// Stand-in element of `oh`.
#[derive(De)] pub struct OhStandIn { pub a: u64 }

#[derive(De)]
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
    pub hlp_start_of_day_account_value: Option<f64>,
    pub pvs: ParentVaultState,
    pub register_token_gas_auction: Option<small::GasAuction>,
    #[serde(default)] pub perp_deploy_gas_auction: Option<small::GasAuction>,
    pub spot_pair_deploy_gas_auction: Option<small::GasAuction>,
    pub hyper_evm: HyperEvmStandIn,
    #[serde(default = "no_votes")] pub vtg: VoteTracker<NoopHardQuorumPolicy, u64, u64, User, NoVoter, ()>,
    pub begin_block_logic_guard: BucketGuard,
    pub user_to_evm_state: L1Map<User, EvmUserState>,
    pub multi_sig_tracker: agents::MultiSigTracker,
    #[serde(default = "no_reserves")] pub reserve_accumulators: ReserveAccumulators,
    pub partial_liquidation_cooldown: Option<Duration>,
    pub evm_enabled: bool,
    pub validator_l1_vote_tracker: ValidatorL1VoteTracker,
    pub staking_link_tracker: StakingLinkTracker,
    pub action_delayer: misc::ActionDelayer,
    pub default_hip3_limits: records::Hip3Limits,
    #[serde(default = "guard")] pub hip3_stale_mark_px_guard: BucketGuard,
    #[serde(default)] pub disabled_precompiles: BTreeSet<Address>,
    #[serde(default = "missing::unix_epoch")] pub lvt: Time,
    #[serde(default)] pub hip3_no_cross: bool,
    #[serde(default)] pub initial_usdc_evm_system_balance: Wei,
    #[serde(default = "no_stream")] pub validator_l1_stream_tracker: oracle_hip3::ValidatorL1StreamTracker,
    #[serde(default)] pub user_to_evm_to_l1_wei_remaining: L1Map<User, Wei>,
    #[serde(default)] pub dex_abstraction_enabled: bool,
    #[serde(default = "no_hil")] pub hil: exch::Hip3BackstopLiquidatorParams,
    #[serde(default)] pub oh: VecDeque<OhStandIn>,
    #[serde(default = "no_pt")] pub pt: PriorityTracker,
    #[serde(default)] pub pmi: Option<bool>,
    #[serde(default)] pub pmn: u64,
    pub lhvt: HashSignatureTracker<L1Hash>,
    #[serde(default = "no_advt")] pub advt: HashSignatureTracker<AbciDigest>,
    pub msc: misc::ExchangeMisc,
    /// Not read by the decoders: 16 bytes at +0x4278 without a niche (inferred from the offset gap).
    #[serde(skip)] pub unread_4278: [u64; 2],
}
fn no_votes() -> VoteTracker<NoopHardQuorumPolicy, u64, u64, User, NoVoter, ()> { VoteTracker::new("vtg", NoopHardQuorumPolicy) }
fn no_reserves() -> ReserveAccumulators { ReserveAccumulators(L1Map::default()) }
fn guard() -> BucketGuard { BucketGuard::now(60_000) }
// The defaults below are not read from the target; they only let a build exercise the readers.
fn no_stream() -> oracle_hip3::ValidatorL1StreamTracker {
    oracle_hip3::ValidatorL1StreamTracker { risk_free_rate: oracle_hip3::MedianStreamTracker { v: L1Map::default(), b: BucketGuard::now(60_000), m: None } }
}
fn no_hil() -> exch::Hip3BackstopLiquidatorParams { exch::Hip3BackstopLiquidatorParams { mode: None, half_life: None, max_slippage: 0.0, max_n_depositors: 0 } }
fn no_pt() -> PriorityTracker {
    PriorityTracker { gpa: None, gpc: GossipPriorityParams::default(), pgp: exch::SeqMap(Default::default()), prp: PriorityRateDelayParams::default(), mdb: Wei::default() }
}
fn no_advt() -> HashSignatureTracker<AbciDigest> {
    HashSignatureTracker {
        tracker: SignatureTracker(VoteTrackerInner { name: "advt".to_string(), hsc: HardQuorum { q: 2.0 / 3.0, i: 0.0 }, i: L1Map::default() }),
        qrs: Vec::new(), highest_quorum_height: 0, htm: L1Map::default(), adu: Duration(10.0), h: HardforkHashTracker::default(),
    }
}
#[cfg(feature = "exchange")] pub fn run(b: &[u8]) { use_it::<Exchange>(b); }

#[cfg(feature = "sizes")]
mod sizes {
    use super::*;
    use std::mem::offset_of;
    macro_rules! at { ($($f:ident $o:literal),* $(,)?) => { $(const _: [(); $o] = [(); offset_of!(Exchange, $f)];)* } }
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

#[inline(never)]
#[cfg(any(feature = "walk", not(feature = "plain")))]
pub fn walks() {
    super::WalkIt::go(std::hint::black_box(<L1Map<User, StakingLinkStandIn>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<u64, records::ReserveAccumulator>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<CValidator, Wei>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<u64, ActionTracker>>::default()));
    super::WalkIt::go(std::hint::black_box(<BTreeSet<User>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, String>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, ScheduledCancel>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, EvmUserState>>::default()));
    super::WalkIt::go(std::hint::black_box(<BTreeSet<Address>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, Wei>>::default()));
}
