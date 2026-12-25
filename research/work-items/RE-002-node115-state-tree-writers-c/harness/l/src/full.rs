//! The saved state as one tree: `AbciState`, `Exchange` with its 59 fields and `Locus` with 17, in serde order.
//! Every part is reached only through its owner, so each sequence is written for the two serializers the node has.
use super::*;
use exch::{BucketCounter, BucketLimits, ScaledVlm, SeqMap};
use spot::{EvmAddress, FixedBytes};
use std::collections::{BTreeSet, VecDeque};

#[derive(Ser)] pub struct Clearinghouses(pub Vec<oracle_hip3::Clearinghouse>);
#[derive(Ser, Clone, Copy)] pub enum Chain { Local, Sandbox, Testnet, Mainnet }
/// Account mode of a user, one letter each.
#[derive(Ser, Clone, Copy, PartialEq, Default)] pub enum Abstraction { #[default] #[serde(rename = "e")] E, #[serde(rename = "i")] I, #[serde(rename = "z")] Z, #[serde(rename = "u")] U, #[serde(rename = "p")] P }
#[derive(Ser, Clone, Copy, PartialEq)] pub enum Flag { #[serde(rename = "s")] S, #[serde(rename = "v")] V }
/// Rate limit counters of one user.
#[derive(Ser)] #[serde(rename = "UserState")] pub struct ActionUserState {
    #[serde(skip_serializing_if = "is_default")] pub ln: u64, #[serde(skip_serializing_if = "is_default")] pub R: usize, #[serde(skip_serializing_if = "is_default")] pub C: Ntli, #[serde(skip_serializing_if = "is_default")] pub P: Ntli,
    #[serde(skip_serializing_if = "is_default")] pub t: Time, #[serde(skip_serializing_if = "is_default")] pub no: usize, #[serde(skip_serializing_if = "is_default")] pub f: bool, #[serde(skip_serializing_if = "is_default")] pub r: usize,
    #[serde(skip_serializing_if = "is_default")] pub a: Abstraction, #[serde(skip_serializing_if = "is_default")] pub s: Option<Flag>,
}
signed_qty!(UsdcNtliPriv, UsdcNtli);
/// Borrow and lend pool.
#[derive(Ser)] pub struct BolePool {
    #[serde(skip_serializing_if = "is_default")] pub dp: bool, #[serde(skip_serializing_if = "is_default")] pub du: bool, #[serde(skip_serializing_if = "is_default")] pub o: bool, #[serde(skip_serializing_if = "is_default")] pub os: bool,
    pub pmmt: u64, pub pmmu: u64, #[serde(skip_serializing_if = "is_default")] pub e: bool,
    #[serde(skip_serializing_if = "is_default")] pub pmv: ScaledVlm, #[serde(skip_serializing_if = "is_default")] pub pma: UsdcNtli, pub r: exch::Reserves, pub p: f64, pub n: f64, pub b: exch::BackstopLiquidator,
    pub bog: BucketGuard, pub pmdl: BucketLimits, pub pml: BucketLimits, pub uobc: BucketCounter, pub ubgl: BucketLimits, pub ubul: BucketLimits,
    #[serde(skip_serializing_if = "is_default")] pub bwo: bool, pub mbs: UsdcNtl, pub u: L1Map<User, book::BoleUserState>,
}
/// Written as the number 0.
pub struct Aux;
impl Serialize for Aux { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(0) } }
#[derive(Ser)] pub struct Locus {
    pub ctx: agents::Context, pub cls: Clearinghouses, pub scl: spot::SpotClearinghouse, pub ftr: trackers::FeeTracker, pub ust: SeqMap<User, ActionUserState>, pub chn: Chain, pub pdl: bool,
    pub uaR: L1Map<User, BTreeSet<spot::AbstractionKind>>, pub blp: BolePool, pub qus: BTreeSet<User>, pub ctr: exch::ExchangeCounters, pub uac: SeqMap<User, exch::AbstractionCounters>, pub vlt: L1Map<User, trackers::Vault>,
    pub hcm: votes::Hip3CrossMarginTradingMode, pub pmu: u64, pub msc: exch::LocusMisc, pub aux: Aux,
}

#[derive(Ser)] pub struct PerpDexs(pub Vec<trackers::PerpDex>);
#[derive(Ser)] pub struct ParentVaultState { pub mptc: u64, pub ptc: u64 }
#[derive(Ser)] pub struct ScheduledCancel { #[serde(skip_serializing_if = "is_default")] pub t: Option<Time>, #[serde(skip_serializing_if = "is_default")] pub n: usize }
#[derive(Ser)] pub struct EvmUserState { #[serde(skip_serializing_if = "is_default")] pub g: u64, #[serde(skip_serializing_if = "is_default")] pub t: usize, #[serde(skip_serializing_if = "is_default")] pub b: bool, #[serde(skip_serializing_if = "is_default")] pub T: Time }
#[derive(Ser)] pub struct StakingLinkTracker { #[serde(skip_serializing_if = "is_default")] pub user_to_staking_link2: L1Map<User, small::StakingLink> }
#[derive(Ser)] pub struct ReserveAccumulators(pub L1Map<u64, records::ReserveAccumulator>);

/// Stand-in for a ruint value: its writer is a function of another codegen unit.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Uint(pub [u64; 4]);
impl Serialize for Uint { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("{:x}", std::hint::black_box(self.0[0]))) } }
/// Stand-in for the signed transaction: 336 bytes aligned to 16, written through an out-of-line function.
pub struct SignedTx(pub [u128; 21]);
impl Serialize for SignedTx { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("{:x}", std::hint::black_box(self.0[0]))) } }
#[derive(Ser)] pub struct Mempool { pub address_to_txs: L1Map<FixedBytes<20>, Vec<(Time, SignedTx)>>, pub len: usize }
/// Stand-in for a block.
pub struct EvmBlock(pub [u64; 90]);
impl Serialize for EvmBlock { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("{:x}", std::hint::black_box(self.0[0]))) } }
#[derive(Ser)] pub struct BuildBlockContext { pub mempool: Mempool, pub bucket_guard: BucketGuard, pub latest_block: Option<EvmBlock> }
#[derive(Ser)] pub enum EvmDb { NoEvmDb {} }
#[derive(Ser)] pub struct EvmState { pub evm_db: EvmDb, pub block_hashes: L1Map<Uint, FixedBytes<32>> }
#[derive(Ser)] pub struct L1ToEvmNativeTokenTransfer { pub wei: Uint, pub user: EvmAddress }
#[derive(Ser)] pub struct L1ToEvmErc20Transfer { pub contract: EvmAddress, pub user: EvmAddress, pub wei: Uint, pub token: exch::Outcome }
#[derive(Ser)] pub struct HyperEvm {
    pub state2: EvmState, pub latest_block2: EvmBlock, pub small_block_context: BuildBlockContext, pub big_block_context: BuildBlockContext, pub is_initialized: bool,
    pub l1_to_evm_native_token_queue: Vec<L1ToEvmNativeTokenTransfer>, pub l1_to_evm_erc20_queue: Vec<L1ToEvmErc20Transfer>, pub l1_transfers_enabled: bool,
    pub disabled_core_writer_actions: BTreeSet<(u8, usize)>, pub put: L1Map<User, Wei>, pub ul: bool, pub ub: Uint, pub ft: VecDeque<L1ToEvmErc20Transfer>, pub mrb: Option<u64>, pub dt: bool,
}
#[derive(Ser)] pub struct OraclePxs { pub pxs2: Vec<oracle_hip3::OracleKindMap<oracle_hip3::OraclePx>> }

#[derive(Ser)] pub struct Exchange {
    pub locus: Locus, pub perp_dexs: PerpDexs, pub spot_books: book::Books<book::SpotMarket>, pub agent_tracker: trackers::AgentTracker,
    pub funding_distribute_guard: BucketGuard, pub funding_update_guard: BucketGuard, pub sub_account_tracker: exch::SubAccountTracker, pub allowed_liquidators: BTreeSet<User>,
    pub bridge2: bridge::Bridge2, pub staking: staking::Staking, pub c_staking: CStaking, pub funding_err_dur_guard: small::ErrDurGuard, pub max_order_distance_from_anchor: f64,
    pub scheduled_freeze_height: Option<u64>, pub cancel_aggressive_orders_at_open_interest_cap_guard: BucketGuard, pub last_hlp_cancel_time: Time, pub post_only_until_time: Time,
    pub post_only_until_height: u64, pub spot_twap_tracker: book::TwapTracker<book::SpotMarket>, pub user_to_display_name: L1Map<User, String>,
    pub book_empty_user_states_pruning_guard: BucketGuard, pub user_to_scheduled_cancel: L1Map<User, ScheduledCancel>, pub hyperliquidity: spot::Hyperliquidity, pub spot_disabled: bool,
    pub prune_agent_idx: usize, pub max_hlp_withdraw_fraction_per_day: f64, pub hlp_start_of_day_account_value: Option<Ntli>, pub pvs: ParentVaultState,
    pub register_token_gas_auction: Option<small::GasAuction>, pub perp_deploy_gas_auction: Option<small::GasAuction>, pub spot_pair_deploy_gas_auction: Option<small::GasAuction>,
    pub hyper_evm: HyperEvm, pub vtg: VoteTracker<NoopHardQuorumPolicy, (), votes::VoteGlobalAction, Validator, CValidator, ()>, pub begin_block_logic_guard: BucketGuard,
    pub user_to_evm_state: L1Map<User, EvmUserState>, pub multi_sig_tracker: agents::MultiSigTracker, pub reserve_accumulators: ReserveAccumulators,
    pub partial_liquidation_cooldown: Option<Duration>, pub evm_enabled: bool, pub validator_l1_vote_tracker: spot::ValidatorL1VoteTracker, pub staking_link_tracker: StakingLinkTracker,
    pub action_delayer: spot::ActionDelayer, pub default_hip3_limits: records::Hip3Limits, pub hip3_stale_mark_px_guard: BucketGuard, pub disabled_precompiles: BTreeSet<Address>,
    pub lvt: Time, pub hip3_no_cross: bool, pub initial_usdc_evm_system_balance: Wei, pub validator_l1_stream_tracker: oracle_hip3::ValidatorL1StreamTracker,
    pub user_to_evm_to_l1_wei_remaining: L1Map<User, Wei>, pub dex_abstraction_enabled: bool, pub hil: exch::Hip3BackstopLiquidatorParams,
    pub oh: VecDeque<((Time, u64), OraclePxs)>, pub pt: exch::PriorityTracker, pub pmi: Option<Address>, pub pmn: u64,
    pub lhvt: HashSignatureTracker<L1Hash>, pub advt: HashSignatureTracker<AbciDigest>, pub msc: spot::ExchangeMisc,
}
#[derive(Ser)] pub struct AbciState { pub exchange: Box<Exchange> }
pub fn run() { all::<AbciState>(); }

