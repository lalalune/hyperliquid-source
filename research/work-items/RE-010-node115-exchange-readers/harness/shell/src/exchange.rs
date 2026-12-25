//! `Exchange`, the root of the exchange state (59 fields). Only its own readers are modelled; see `base_shell` for the stand-ins.
use base_shell::stream::*;
use base_shell::time::*;
use base_shell::*;
use crate::locus::Locus;
use serde::Deserialize as De;
use std::collections::{BTreeSet, BinaryHeap, VecDeque};
use std::num::NonZeroU64;

// Values that stay in registers or are copied.
/// An amount with a reader of its own in the node (text or number); its rules are not modelled.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] pub struct Wei(pub u64);
impl<'de> De<'de> for Wei {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; Ok(Wei(std::hint::black_box(v))) }
}
#[derive(De)] pub struct ErrDurGuard { pub err_duration: Duration, pub first_err_time: Option<Time>, pub last_err_time: Option<Time> }
#[derive(De)] pub struct GasAuction { pub bucket_guard: BucketGuard, pub start_gas_wei: Wei, pub end_gas_wei: Option<Wei>, pub token: u64, pub initial_gas_to_last_auction_gas_ratio: NonZeroU64, pub min_gas: Wei }
#[derive(De)] pub struct ParentVaultState { pub mptc: u64, pub ptc: u64 }
#[derive(De)] pub struct Hip3Limits { pub total_oi_cap2: u64, pub oi_sz_cap_per_perp: u64, pub max_transfer_ntl2: u64, pub max_under_initial_margin_transfer_ntl2: u64, pub daily_px_range: NonZeroU64, pub max_n_users_with_positions: u64 }
#[derive(De, Default)] pub enum LiquidatorMode { #[serde(rename = "e")] Enable, #[serde(rename = "x")] Exclude, #[default] #[serde(rename = "d")] Disable }
#[derive(De)] pub struct Hip3BackstopLiquidatorParams { #[serde(rename = "m", default)] pub mode: LiquidatorMode, pub half_life: Option<Duration>, #[serde(default)] pub max_slippage: f64, #[serde(default = "thousand")] pub max_n_depositors: u64 }

// Records whose drop is a call: size, first word and the calls of the drop glue only.
owning_record!(PerpDex, u64, 49);
owning_record!(Book, u64, 21);
owning_record!(Bridge2, Option<u64>, 45);
owning_record!(CStaking, Option<u64>, 92);
owning_record!(HyperEvm, Option<u64>, 359);
owning_record!(ExchangeMisc, Option<u64>, 15);
#[derive(De)] pub struct PerpDexs(pub Vec<PerpDex>);
#[derive(De)] pub struct Books(pub Vec<Book>);

// Records made of containers: the containers and the row sizes are those of the node.
// Two types of 32-byte hashes: the node drops the trackers of the two through separate functions.
#[derive(De, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] #[repr(C)] pub struct L1Hash(pub [u8; 32]);
#[derive(De, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] #[repr(C)] pub struct AbciDigest(pub [u8; 32]);
#[derive(De)] pub struct MainAgent { pub v: Option<Time>, pub a: User }
#[derive(De)] pub struct ExtraAgent { pub n: String, pub v: Option<Time>, pub a: User }
#[derive(De)] pub struct AgentTracker {
    pub user_to_main_agent: SeqMap<User, MainAgent>,
    #[serde(default)] pub user_to_extra_agents: SeqMap<User, Vec<ExtraAgent>>,
    pub agent_to_user: SeqMap<User, User>,
    #[serde(default)] pub address_to_nonce_set: SeqMap<User, BTreeSet<u64>>,
    #[serde(default)] pub user_to_pending_agent_removals: SeqMap<User, (User, Time)>,
}
#[derive(De)] pub struct SubAccount { pub n: String, pub s: User, pub m: User }
#[derive(De)] pub struct SubAccountTracker { pub user_to_sub_accounts: SeqMap<User, Vec<SubAccount>>, pub sub_account_to_master: SeqMap<User, User> }
#[derive(De)] pub struct ValidatorState { pub delegations: L1Map<User, Wei>, pub hot_user: User, pub cold_user: User }
#[derive(De)] pub struct EpochState { pub validator_states: L1Map<User, ValidatorState>, pub start_time: Time }
#[derive(De)] pub struct Staking {
    pub epoch_states: L1Map<u64, EpochState>, pub active_epoch: u64, pub cur_epoch_state: EpochState, pub cur_epoch: u64,
    pub epoch_duration_seconds: NonZeroU64, #[serde(default)] pub allowed_validators: BTreeSet<User>,
}
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct TwapHeapKey { pub next_slice_time: Time, pub user: User, pub twap_id: u64 }
#[derive(De)] pub struct TwapTracker {
    pub running_heap: BinaryHeap<TwapHeapKey>, pub user_to_id_to_state: L1Map<User, L1Map<u64, Fill<16>>>, #[serde(default)] pub user_to_id_to_waiting: L1Map<User, L1Map<u64, Fill<14>>>,
}
#[derive(De)] pub struct ScheduledCancel { pub t: Option<Time>, pub n: u64 }
#[derive(De)] pub struct Range { pub order_sz: u64, pub points: Vec<Fill<3>> }
#[derive(De)] pub struct Hyperliquidity { pub spot_to_range: L1Map<u64, Option<Range>>, #[serde(default = "every_three_seconds")] pub ensure_order_bucket_guard: BucketGuard }
#[derive(De)] pub struct ValueState { pub vks: L1Map<User, ()>, pub hvs: L1Map<User, ()> }
#[derive(De)] pub struct UniqueKeyState<V: Ord> { pub qst: Option<V>, #[serde(bound(deserialize = "V: De<'de> + Ord"))] pub vts: L1Map<V, ValueState> }
#[derive(De)] #[serde(bound(deserialize = "K: De<'de> + Ord, V: De<'de> + Ord, P: De<'de>"))] pub struct VoteTrackerInner<P, K: Ord, V: Ord> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V>> }
#[derive(De)] #[serde(bound(deserialize = "K: De<'de> + Ord, V: De<'de> + Ord, P: De<'de>"))] pub struct VoteTracker<P, K: Ord, V: Ord>(VoteTrackerInner<P, K, V>);
impl<P, K: Ord, V: Ord> VoteTracker<P, K, V> { pub fn new(name: &str, hsc: P) -> Self { let i = L1Map::default(); Self(VoteTrackerInner { name: name.to_string(), hsc, i }) } }
#[derive(De)] pub struct NoPolicy;
#[derive(De)] pub struct HardQuorum { pub q: f64, pub i: f64 }
#[derive(De)] pub struct EvmUserState { pub g: u64, pub t: u64, pub b: bool, pub T: Time }
#[derive(De)] pub struct MultiSigSigners { pub authorized_users: BTreeSet<User>, pub threshold: u64 }
#[derive(De)] pub struct MultiSigTracker { pub user_to_multi_sig_signers: L1Map<User, MultiSigSigners> }
#[derive(De)] pub struct ReserveAccumulators(pub L1Map<u64, Fill<9>>);
#[derive(De)] pub struct L1VoteStakes { pub vas: L1Map<User, Wei>, pub qsf: f64 }
#[derive(De)] pub struct ActionTracker { pub eti: Time, pub vtr: VoteTracker<HardQuorum, u64, u64>, pub qre: bool, pub sta: L1VoteStakes }
#[derive(De)] pub struct ActionKey { pub name: String, pub rest: Fill<19> }
impl PartialEq for ActionKey { fn eq(&self, o: &Self) -> bool { self.name == o.name } }
impl Eq for ActionKey {}
impl PartialOrd for ActionKey { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for ActionKey { #[inline(never)] fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.name.cmp(&o.name) } }
#[derive(De)] pub struct ValidatorL1VoteTracker { pub prune_bucket_guard: BucketGuard, #[serde(default)] pub at2: L1Map<ActionKey, ActionTracker>, pub active: bool, pub hc: HardQuorum }
#[derive(De)] pub enum StakingLink { Requested { staking_user: User }, Linked { staking_user: User }, Staker { trading_user: User }, None }
#[derive(De)] pub struct StakingLinkTracker { #[serde(default)] pub user_to_staking_link2: L1Map<User, StakingLink> }
owning_record!(DelayedAction, u64, 26);
#[derive(De)] pub struct ActionDelayer {
    pub delayed_actions: L1Map<Time, Vec<DelayedAction>>, pub user_to_n_delayed_actions: L1Map<User, u64>, #[serde(default)] pub ldb: L1Map<User, Time>,
    pub n_total_delayed_actions: u64, pub max_n_delayed_actions: u64, pub delay_scale: f64,
}
#[derive(De)] pub struct Offer { pub a: Option<u64>, pub v: Vec<Fill<12>> }
#[derive(De)] pub struct GossipPriorityGasAuctions(pub Vec<Fill<9>>);
#[derive(De, Default)] pub struct PriorityTracker {
    pub gpa: Option<GossipPriorityGasAuctions>, #[serde(default)] pub gpc: GossipPriorityParams, #[serde(default)] pub pgp: SeqMap<User, Fill<4>>,
    #[serde(default)] pub prp: PriorityRateDelayParams, #[serde(default)] pub mdb: Wei,
}
#[derive(De)] pub struct GossipPriorityParams { pub gm: u64 }
impl Default for GossipPriorityParams { fn default() -> Self { Self { gm: 5 } } }
#[allow(non_snake_case)] #[derive(De)] pub struct PriorityRateDelayParams { pub d: Duration, pub D: Duration, pub r: f64, #[serde(default)] pub b: Option<Duration>, #[serde(default)] pub a: bool, #[serde(default)] pub A: Option<Duration> }
impl Default for PriorityRateDelayParams { fn default() -> Self { Self { d: Duration(0.01), D: Duration(0.4), r: 0.0008, b: None, a: false, A: None } } }
#[derive(De)] pub struct HashHardQuorum<H> { pub h: H, pub a: L1Map<User, Fill<9>>, pub b: L1Map<User, Fill<9>> }
#[derive(De)] pub struct HardforkHashTracker<H> { pub q: bool, pub l: Option<H> }
#[derive(De)] #[serde(bound(deserialize = "H: De<'de> + Ord"))] pub struct HashSignatureTracker<H: Ord> {
    pub tracker: VoteTracker<HardQuorum, u64, H>, pub qrs: Vec<(u64, HashHardQuorum<H>)>, pub highest_quorum_height: u64,
    #[serde(default)] pub htm: L1Map<u64, Time>, pub adu: Duration, pub h: HardforkHashTracker<H>,
}

#[derive(De)]
pub struct Exchange {
    pub locus: Locus,
    pub perp_dexs: PerpDexs,
    pub spot_books: Books,
    pub agent_tracker: AgentTracker,
    pub funding_distribute_guard: BucketGuard,
    pub funding_update_guard: BucketGuard,
    pub sub_account_tracker: SubAccountTracker,
    pub allowed_liquidators: BTreeSet<User>,
    pub bridge2: Bridge2,
    pub staking: Staking,
    pub c_staking: CStaking,
    pub funding_err_dur_guard: ErrDurGuard,
    pub max_order_distance_from_anchor: f64,
    pub scheduled_freeze_height: Option<u64>,
    pub cancel_aggressive_orders_at_open_interest_cap_guard: BucketGuard,
    pub last_hlp_cancel_time: Time,
    pub post_only_until_time: Time,
    pub post_only_until_height: u64,
    pub spot_twap_tracker: TwapTracker,
    pub user_to_display_name: L1Map<User, String>,
    pub book_empty_user_states_pruning_guard: BucketGuard,
    pub user_to_scheduled_cancel: L1Map<User, ScheduledCancel>,
    pub hyperliquidity: Hyperliquidity,
    pub spot_disabled: bool,
    pub prune_agent_idx: usize,
    pub max_hlp_withdraw_fraction_per_day: f64,
    pub hlp_start_of_day_account_value: Option<Wei>,
    pub pvs: ParentVaultState,
    pub register_token_gas_auction: Option<GasAuction>,
    #[serde(default)] pub perp_deploy_gas_auction: Option<GasAuction>,
    pub spot_pair_deploy_gas_auction: Option<GasAuction>,
    pub hyper_evm: HyperEvm,
    #[serde(default = "no_votes")] pub vtg: VoteTracker<NoPolicy, u64, u64>,
    pub begin_block_logic_guard: BucketGuard,
    pub user_to_evm_state: L1Map<User, EvmUserState>,
    pub multi_sig_tracker: MultiSigTracker,
    #[serde(default = "no_reserves")] pub reserve_accumulators: ReserveAccumulators,
    pub partial_liquidation_cooldown: Option<Duration>,
    pub evm_enabled: bool,
    pub validator_l1_vote_tracker: ValidatorL1VoteTracker,
    pub staking_link_tracker: StakingLinkTracker,
    pub action_delayer: ActionDelayer,
    #[serde(alias = "default_perp_dex_limits")] pub default_hip3_limits: Hip3Limits,
    #[serde(default = "every_three_seconds")] pub hip3_stale_mark_px_guard: BucketGuard,
    #[serde(default)] pub disabled_precompiles: BTreeSet<Address>,
    #[serde(default)] pub lvt: Time,
    #[serde(default = "yes", alias = "hip3_isolated_only")] pub hip3_no_cross: bool,
    #[serde(default)] pub initial_usdc_evm_system_balance: Wei,
    #[serde(default)] pub validator_l1_stream_tracker: ValidatorL1StreamTracker,
    #[serde(default)] pub user_to_evm_to_l1_wei_remaining: L1Map<User, Wei>,
    #[serde(default = "yes")] pub dex_abstraction_enabled: bool,
    #[serde(default = "no_hil")] pub hil: Hip3BackstopLiquidatorParams,
    #[serde(default)] pub oh: VecDeque<Offer>,
    #[serde(default)] pub pt: PriorityTracker,
    #[serde(default)] pub pmi: Option<User>,
    #[serde(default)] pub pmn: usize,
    pub lhvt: HashSignatureTracker<L1Hash>,
    #[serde(default = "no_advt")] pub advt: HashSignatureTracker<AbciDigest>,
    pub msc: ExchangeMisc,
    /// 16 bytes that no reader fills from input.
    #[serde(skip)] pub unread: std::cell::OnceCell<u64>,
}
fn yes() -> bool { true }
fn thousand() -> u64 { 1_000 }
fn every_three_seconds() -> BucketGuard { BucketGuard::new(NonZeroU64::new(3_000).unwrap()) }
fn no_votes() -> VoteTracker<NoPolicy, u64, u64> { VoteTracker::new("vtg", NoPolicy) }
fn no_reserves() -> ReserveAccumulators { ReserveAccumulators(L1Map::default()) }
fn no_hil() -> Hip3BackstopLiquidatorParams { Hip3BackstopLiquidatorParams { max_slippage: 0.0, max_n_depositors: 1_000, mode: LiquidatorMode::Disable, half_life: None } }
fn no_advt() -> HashSignatureTracker<AbciDigest> {
    HashSignatureTracker { tracker: VoteTracker::new("advt", HardQuorum { q: 2.0 / 3.0, i: 0.0 }), qrs: Vec::new(), highest_quorum_height: 0, htm: L1Map::default(), adu: Duration(10.0), h: HardforkHashTracker { q: false, l: None } }
}
mod sizes {
    use super::*;
    use std::mem::offset_of;
    /// Offsets of the state in memory; the value read from input has 0x1b20 bytes less in `hyper_evm`.
    const fn read(o: usize) -> usize { if o >= 0x37e0 { o - 0x1b20 } else { o } }
    macro_rules! at { ($($f:ident $o:literal),* $(,)?) => { $(const _: [(); read($o)] = [(); offset_of!(Exchange, $f)];)* } }
    const _: [(); 0xbb8] = [(); std::mem::size_of::<HyperEvm>()];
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
        disabled_precompiles 0x4250, initial_usdc_evm_system_balance 0x4268, pmn 0x4270, unread 0x4278,
        last_hlp_cancel_time 0x4288, post_only_until_time 0x4294, lvt 0x42a0, spot_disabled 0x42ac, evm_enabled 0x42ad,
        hip3_no_cross 0x42ae, dex_abstraction_enabled 0x42af, pmi 0x42b0);
}

fn use_it<'a, T: De<'a>>(b: &'a [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b));
    let _ = std::hint::black_box(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap_or("")));
}
pub fn run(b: &[u8]) { use_it::<Exchange>(b); use_it::<Option<Exchange>>(b); }
