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
#[derive(De)] pub struct StakingLinkTracker { #[serde(default)] pub user_to_staking_link2: L1Map<User, StakingLink> }
#[derive(De)] pub enum StakingLink { Requested { staking_user: User }, Linked { staking_user: User }, Staker { trading_user: User }, None }
#[cfg(not(feature = "bare_reserves"))] #[derive(De, Default)] pub struct ReserveAccumulators(pub L1Map<u64, records::ReserveAccumulator>);
#[cfg(feature = "bare_reserves")] pub type ReserveAccumulators = L1Map<u64, records::ReserveAccumulator>;
/// Stand-in for `HyperEvm`: the Exchange map reader 0x1850600 copies the value of the `HyperEvm` reader 0x18d0d90
/// into the result with one 0xbb8-byte copy (+0x1108), the size of the `HyperEvm` of RE-008-alt-state-type-decoders
/// (`harness/evm`, a crate whose dependency versions conflict with this one). The leading `Option<u64>` gives it a
/// widened-tag niche (as that type's `mrb`), the maps and vectors give it an out-of-line drop like 0x18a8830.
#[derive(De)] pub struct HyperEvmStandIn {
    pub o: Option<u64>, pub a: L1Map<u64, String>, pub b: L1Map<u64, String>, pub c: Vec<String>, pub d: VecDeque<String>,
    #[serde(skip)] pub pad: PadB30,
}
pub struct PadB30(pub [u64; 0xb30 / 8]);
/// The real record's drop glue hands its address to code that LLVM cannot look into.
impl Drop for PadB30 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(self); misc::may_unwind(); } }
impl Default for PadB30 { fn default() -> Self { PadB30([0; 0xb30 / 8]) } }
#[derive(De)] pub struct ValidatorHardPolicy { pub q: f64, pub i: f64 }
#[derive(De)] pub struct L1VoteStakes { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }
#[derive(De)] pub struct ActionTracker { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: L1VoteStakes, #[serde(skip)] pub w: Weight }
/// Zero-size: keeps the drops of the two row halves out of line, as the node's are (0x24b5c60, 0x24b4bf0).
#[derive(Default)] pub struct Weight;
impl Drop for Weight { #[inline(always)] fn drop(&mut self) { misc::may_unwind(); misc::may_unwind(); misc::may_unwind(); misc::may_unwind(); misc::may_unwind(); misc::may_unwind(); misc::may_unwind(); misc::may_unwind(); } }
/// The vote action as a map key: 0xb0 bytes that start with a text; only the text is compared here.
#[derive(De)] pub struct ActionKey { pub name: String, pub rest: Words<19>, #[serde(skip)] pub w: Weight }
impl PartialEq for ActionKey { fn eq(&self, o: &Self) -> bool { self.name == o.name } }
impl Eq for ActionKey {}
impl PartialOrd for ActionKey { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for ActionKey { #[inline(never)] fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.name.cmp(&o.name) } }
#[derive(Clone, Copy)] pub struct Words<const N: usize>(pub [u64; N]);
impl<'de, const N: usize> De<'de> for Words<N> {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; Ok(std::hint::black_box(Words([v; N]))) }
}
const _: () = assert!(std::mem::size_of::<(ActionKey, ActionTracker)>() == 0x130);
/// RE-008-alt-state-type-decoders `votes.rs`; the key is a stand-in because this crate's vote action is not `Ord`.
#[derive(De)] pub struct ValidatorL1VoteTracker {
    pub prune_bucket_guard: BucketGuard, #[serde(default)] pub at2: L1Map<ActionKey, ActionTracker>, pub active: bool, pub hc: ValidatorHardPolicy,
}
/// RE-002-node115-serde-family-b `exch.rs`: `gpc` and `prp` are plain values with defaults, not options. This
/// crate's `exch::PriorityTracker` (an option for `gpc`) is 8 bytes larger and moves every later field (checked).
#[derive(De, Default)] pub struct PriorityTracker {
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
/// Stand-in element of `oh`: the node drops `oh` with 0x1d9e0f0, a deque of 40-byte elements that free a vector of
/// 96-byte items stored at +0x10 of each element.
#[derive(De)] pub struct OhStandIn { pub a: Option<u64>, pub v: Vec<[u64; 12]> }
/// RE-002-node115-serde-family-b `exch.rs`; the JSON Exchange reader 0x1f2bd40 builds the same default
/// (mode 2, no half life, 0.0, 1000).
#[derive(De)] pub struct Hip3BackstopLiquidatorParams { #[serde(rename = "m", default)] pub mode: LiquidatorMode, pub half_life: Option<Duration>, #[serde(default)] pub max_slippage: f64, #[serde(default = "thousand")] pub max_n_depositors: u64 }
#[derive(De, Default)] pub enum LiquidatorMode { #[serde(rename = "e")] Enable, #[serde(rename = "x")] Exclude, #[default] #[serde(rename = "d")] Disable }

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
    pub hlp_start_of_day_account_value: Option<Ntl>,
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
    #[serde(alias = "default_perp_dex_limits")] pub default_hip3_limits: records::Hip3Limits,
    #[serde(default = "guard")] pub hip3_stale_mark_px_guard: BucketGuard,
    #[serde(default)] pub disabled_precompiles: BTreeSet<Address>,
    #[serde(default = "missing::unix_epoch")] pub lvt: Time,
    #[serde(default = "yes", alias = "hip3_isolated_only")] pub hip3_no_cross: bool,
    #[serde(default)] pub initial_usdc_evm_system_balance: Wei,
    #[serde(default = "no_stream")] pub validator_l1_stream_tracker: oracle_hip3::ValidatorL1StreamTracker,
    #[serde(default)] pub user_to_evm_to_l1_wei_remaining: L1Map<User, Wei>,
    #[serde(default = "yes")] pub dex_abstraction_enabled: bool,
    #[serde(default = "no_hil")] pub hil: Hip3BackstopLiquidatorParams,
    #[serde(default)] pub oh: VecDeque<OhStandIn>,
    #[serde(default)] pub pt: PriorityTracker,
    #[serde(default)] pub pmi: Option<User>,
    #[serde(default)] pub pmn: usize,
    pub lhvt: HashSignatureTracker<L1Hash>,
    #[serde(default = "no_advt")] pub advt: HashSignatureTracker<AbciDigest>,
    pub msc: misc::ExchangeMisc,
    /// Not read by the decoders: 16 bytes without a niche, of which the map reader writes only the first word (0) as
    /// the default. A cell around an option has that shape; which one is not known.
    #[serde(skip)] pub unread_4278: std::cell::OnceCell<u64>,
}
fn no_votes() -> VoteTracker<NoopHardQuorumPolicy, u64, u64, User, NoVoter, ()> { VoteTracker::new("vtg", NoopHardQuorumPolicy) }
fn no_reserves() -> ReserveAccumulators { Default::default() }
fn guard() -> BucketGuard { BucketGuard::new(std::num::NonZeroU64::new(3_000).unwrap()) }
fn yes() -> bool { true }
// The defaults below are not read from the target; they only let a build exercise the readers.
#[inline(never)]
fn no_stream() -> oracle_hip3::ValidatorL1StreamTracker {
    oracle_hip3::ValidatorL1StreamTracker { risk_free_rate: oracle_hip3::MedianStreamTracker { v: L1Map::default(), b: BucketGuard::new(std::num::NonZeroU64::new(86_400_000).unwrap()), m: None } }
}
// `no_hil` and `missing::unix_epoch` are visible in the unit of the readers but cost more than the MIR inliner takes, so
// that LLVM inlines them before the link. The order of the defaults' stores in the node shows this stage.
#[inline] fn no_hil() -> Hip3BackstopLiquidatorParams {
    let n = u64::try_from(10i32).unwrap() * u64::try_from(10i32).unwrap() * u64::try_from(5i32).unwrap() * u64::try_from(2i32).unwrap();
    Hip3BackstopLiquidatorParams { max_slippage: 0.0, max_n_depositors: n, mode: LiquidatorMode::Disable, half_life: None }
}
fn thousand() -> u64 { 1_000 }
fn no_advt() -> HashSignatureTracker<AbciDigest> {
    HashSignatureTracker {
        tracker: SignatureTracker(VoteTrackerInner { name: "advt".to_string(), hsc: HardQuorum { q: 2.0 / 3.0, i: 0.0 }, i: L1Map::default() }),
        qrs: Vec::new(), highest_quorum_height: 0, htm: L1Map::default(), adu: Duration(10.0), h: HardforkHashTracker::default(),
    }
}
#[cfg(feature = "exchange")] pub fn run(b: &[u8]) {
    walk_set::<User>(std::hint::black_box(Default::default()));
    // Maps that the node also takes apart by value elsewhere; the two copies of the readers differ in which.
    walk::<User, Wei>(std::hint::black_box(Default::default()));
    walk::<User, usize>(std::hint::black_box(Default::default())); walk::<User, Time>(std::hint::black_box(Default::default()));
    walk::<ActionKey, ActionTracker>(std::hint::black_box(Default::default()));
    #[cfg(feature = "wa")] { walk::<User, (usize, misc::UtaKind)>(std::hint::black_box(Default::default())); walk::<User, L1Map<crate::TwapId, book::TwapState<book::SpotMarket>>>(std::hint::black_box(Default::default())); walk::<CValidator, misc::PublisherVisorVersionReport>(std::hint::black_box(Default::default())); }
    #[cfg(feature = "wa")] { walk::<u64, HeightTime>(std::hint::black_box(Default::default())); walk::<User, EvmUserState>(std::hint::black_box(Default::default())); walk::<User, ScheduledCancel>(std::hint::black_box(Default::default())); }
    #[cfg(feature = "wb")] {
        crate::by_address::keep();
        walk::<Time, Vec<misc::DelayedAction>>(std::hint::black_box(Default::default()));
        walk::<User, StakingLink>(std::hint::black_box(Default::default()));
        walk::<u64, records::ReserveAccumulator>(std::hint::black_box(Default::default()));
        walk::<User, agents::MultiSigSigners>(std::hint::black_box(Default::default()));
        walk::<CValidator, small::LatestValue<f64>>(std::hint::black_box(Default::default()));
    }
    use_it::<Exchange>(b); use_it::<Option<Exchange>>(b);
}

#[cfg(feature = "sizes")]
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
