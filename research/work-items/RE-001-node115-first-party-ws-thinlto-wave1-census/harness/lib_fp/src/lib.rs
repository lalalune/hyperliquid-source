#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_snake_case)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::net::Ipv4Addr;

// =========================================================================
// 1. Enums (Serialize + Deserialize + Debug + Clone + PartialEq)
// =========================================================================

// constants
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpotMarkKind { Spot, Mark, ExternalPerp }

// orderbook
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    #[serde(alias = "B")] Bid,
    #[serde(alias = "A")] Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SideShort {
    #[serde(rename = "B", alias = "Bid")] Bid,
    #[serde(rename = "A", alias = "Ask")] Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tpsl {
    #[serde(rename = "tp")] Tp,
    #[serde(rename = "sl")] Sl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Grouping { Na, NormalTpsl, PositionTpsl }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Retracement { Px(u64), Pct(u64) }

// risk
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode { Normal, NoCross, StrictIsolated }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PositionIndex { Cross, Isolated { asset: usize } }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Leverage { Cross(u32), Isolated { leverage: u32, raw_usd: i64 } }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OracleKind { Spot, Mark, ExternalPerp }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReferenceOracleMode { Normal, Constant, Halted }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3BackstopLiquidatorMode { Disabled, Enabled }

// vaults
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultRelationshipKind { Normal, Child, Parent }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child { parent: [u8; 20] },
    Parent { child_addresses: Vec<[u8; 20]> },
}

// evm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxTypeWire { Legacy, Eip2930, Eip1559, Eip4844, Eip7702 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvmBlockWire { Reth115(Vec<u8>) }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvmDbSerde { NoEvmDb }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadPrecompileResult { Ok, OutOfGas, Error, UnexpectedError }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadPrecompileResultData {
    Ok(Vec<u8>),
    OutOfGas,
    Error,
    UnexpectedError,
}

// transport / node-runtime
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeIp { Ip(Ipv4Addr) }

// action-wire / exchange / dex-registry / assets / staking
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelayedActionBroadcaster { Evm, Broadcaster }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeActionKind { SplitOutcome, MergeOutcome, MergeQuestion, NegateOutcome }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BoleOperation { Borrow, Supply, Repay, Withdraw }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GrowthMode { Normal, Enabled, Blocked }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DexDisabledState { Na, Disabled, UserDisabled }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum QuoteTokenStatus { Disabled, Enabled }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StakingLink { Requested([u8; 20]), TradingUser([u8; 20]), StakingUser([u8; 20]) }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UsdcRouting { Normal, PreferCctp { min_balance: u64 } }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExchangeKind { Exchange, Rpc, EvmState }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UserAbstraction { Default, Disabled, UnifiedAccount, PortfolioMargin, DexAbstraction }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumStatus { NotReached, Reached, Expired }

// =========================================================================
// 2. Newtype / Tuple Structs (Serialize + Deserialize + Debug + Clone + Eq)
// =========================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Perp(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Spot(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Token(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Oid(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Nonce(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SystemNonce(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Decibps(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PriorityRate(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Discount(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MarginTableId(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MaxLeverage(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Outcome(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Question(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReserveIndex(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TemplateId(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DestinationChainId(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct User(pub [u8; 20]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Address(pub [u8; 20]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct L1Hash(pub [u8; 32]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct L1TxHash(pub [u8; 32]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TokenId(pub [u8; 16]);
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenName(pub String);
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerpCoin(pub String);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetWire(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share(pub u64);

// =========================================================================
// 3. Domain & Wire Structs (Serialize + Deserialize + Debug + Clone + Eq)
// =========================================================================

// action-wire / action-dispatch
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScheduleCancelAction { pub time: Option<u64> }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetReferrerAction { pub code: String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetDisplayNameAction { pub name: String }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReserveRequestWeightAction { pub weight: usize }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmUserModifyAction { pub using_big_blocks: bool }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentSetAbstractionAction { pub abstraction: UserAbstraction }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateLeverageAction { pub asset: usize, pub is_cross: bool, pub leverage: u32 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIsolatedMarginAction { pub asset: usize, pub is_buy: bool, pub ntli: i64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoopAction;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentEnableDexAbstractionAction;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmRawTxAction { pub data: Vec<u8> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartFeeTrialAction { pub max_fee_rate: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubAccountTransferAction { pub sub_account_user: User, pub is_deposit: bool, pub usd: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultTransferAction { pub vault_address: Address, pub is_deposit: bool, pub usd: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cancel { pub a: usize, pub o: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelAction { pub cancels: Vec<Cancel> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelByCloid { pub asset: usize, pub cloid: [u8; 16] }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelByCloidAction { pub cancels: Vec<CancelByCloid> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LimitOrderWire { pub tif: Tif }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwapCancelWire { pub a: usize, pub t: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwapWire { pub a: usize, pub b: bool, pub s: u64, pub r: bool, pub m: usize, pub t: bool }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TopUpStrictIsolatedMarginAction { pub asset: usize, pub leverage: u32 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateUserLeverageAction { pub user: User, pub asset: usize, pub leverage: u32 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveBuilderFeeAction { pub max_fee_rate: String, pub builder: Address, pub nonce: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemApproveBuilderFeeAction { pub max_fee_rate: Decibps, pub builder: User }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemUsdClassTransferAction { pub ntl: u64, pub to_perp: bool }

// risk / vaults / fees / bridge / l1-shared / evm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CumFunding { pub all_time: i64, pub since_open: i64, pub since_change: i64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ownership { pub fraction: u64, pub basis: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubBuilder { pub builder: User, pub share: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderBuilderInfo { pub builder: User, pub fee_rate: Decibps, pub sub_builders: Vec<SubBuilder> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAndNonce { pub user: User, pub nonce: Nonce }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAndUsd { pub user: User, pub usd: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationAndUsd { pub destination: User, pub usd: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmEscrowLimits { pub max_balance: u64, pub max_daily: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketCounter { pub n: u64, pub last_time: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketLimits { pub max_n: u64, pub duration_secs: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LevelSummary { pub px: u64, pub sz: u64, pub n: usize }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawMarginTier { pub lower_bound: u64, pub max_leverage: MaxLeverage }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawMarginTable { pub description: String, pub margin_tiers: Vec<RawMarginTier> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityKey { pub rate: PriorityRate, pub user: User }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayedActionId { pub time: u64, pub id: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSigSigners { pub authorized_users: Vec<User>, pub threshold: usize }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmContract { pub address: Address, pub evm_extra_wei_decimals: i8 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OraclePx { pub px: u64, pub last_update_time: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Context { pub height: u64, pub time: u64, pub tx_index: usize }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveLegState { pub balance: u64, pub index: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserBalance { pub total: u64, pub hold: u64, pub entry_ntl: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositVoteStats { pub n_votes: usize, pub total_stake: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishedDeposit { pub user: User, pub usd: u64, pub tx_hash: L1TxHash }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmUserState { pub nonce: u64, pub balance: u64, pub storage: BTreeMap<u64, u64>, pub touched: BTreeSet<u64> }

// Generic exercise helper so every type emits full RMP + JSON Serialize & Deserialize + Debug + Clone + Eq!
#[inline(never)]
fn exercise_one<T>(val: T, raw: &[u8])
where
    T: Serialize + for<'de> Deserialize<'de> + std::fmt::Debug + Clone + PartialEq,
{
    let v1 = black_box(val);
    let v2 = black_box(v1.clone());
    let _ = black_box(v1 == v2);
    let _ = black_box(format!("{v1:?}"));
    let _ = black_box(rmp_serde::to_vec(&v1));
    let _ = black_box(rmp_serde::to_vec_named(&v1));
    let _ = black_box(serde_json::to_vec(&v1));
    let _ = black_box(rmp_serde::from_slice::<T>(black_box(raw)));
    let _ = black_box(serde_json::from_slice::<T>(black_box(raw)));
}

#[inline(never)]
pub fn run_all(raw: &[u8]) {
    exercise_one(Chain::Mainnet, raw);
    exercise_one(SpotMarkKind::Spot, raw);
    exercise_one(Side::Bid, raw);
    exercise_one(SideShort::Bid, raw);
    exercise_one(Tif::Gtc, raw);
    exercise_one(Tpsl::Tp, raw);
    exercise_one(Grouping::Na, raw);
    exercise_one(Retracement::Px(1), raw);
    exercise_one(MarginMode::Normal, raw);
    exercise_one(PositionIndex::Cross, raw);
    exercise_one(Leverage::Cross(10), raw);
    exercise_one(OracleKind::Mark, raw);
    exercise_one(ReferenceOracleMode::Normal, raw);
    exercise_one(Hip3BackstopLiquidatorMode::Enabled, raw);
    exercise_one(VaultRelationshipKind::Normal, raw);
    exercise_one(VaultRelationship::Normal, raw);
    exercise_one(TxTypeWire::Eip1559, raw);
    exercise_one(EvmBlockWire::Reth115(Vec::new()), raw);
    exercise_one(EvmDbSerde::NoEvmDb, raw);
    exercise_one(ReadPrecompileResult::Ok, raw);
    exercise_one(ReadPrecompileResultData::Ok(Vec::new()), raw);
    exercise_one(NodeIp::Ip(Ipv4Addr::LOCALHOST), raw);
    exercise_one(DelayedActionBroadcaster::Evm, raw);
    exercise_one(OutcomeActionKind::SplitOutcome, raw);
    exercise_one(BoleOperation::Borrow, raw);
    exercise_one(GrowthMode::Normal, raw);
    exercise_one(DexDisabledState::Na, raw);
    exercise_one(QuoteTokenStatus::Enabled, raw);
    exercise_one(StakingLink::Requested([0; 20]), raw);
    exercise_one(UsdcRouting::Normal, raw);
    exercise_one(ExchangeKind::Exchange, raw);
    exercise_one(UserAbstraction::Default, raw);
    exercise_one(QuorumStatus::Reached, raw);

    exercise_one(Perp(0), raw);
    exercise_one(Spot(0), raw);
    exercise_one(Token(0), raw);
    exercise_one(Oid(1), raw);
    exercise_one(Nonce(1), raw);
    exercise_one(SystemNonce(1), raw);
    exercise_one(Decibps(1), raw);
    exercise_one(PriorityRate(1), raw);
    exercise_one(Discount(1), raw);
    exercise_one(MarginTableId(1), raw);
    exercise_one(MaxLeverage(20), raw);
    exercise_one(Outcome(0), raw);
    exercise_one(Question(0), raw);
    exercise_one(ReserveIndex(0), raw);
    exercise_one(TemplateId(0), raw);
    exercise_one(DestinationChainId(1), raw);
    exercise_one(User([0; 20]), raw);
    exercise_one(Address([0; 20]), raw);
    exercise_one(L1Hash([0; 32]), raw);
    exercise_one(L1TxHash([0; 32]), raw);
    exercise_one(TokenId([0; 16]), raw);
    exercise_one(TokenName(String::new()), raw);
    exercise_one(PerpCoin(String::new()), raw);
    exercise_one(AssetWire(0), raw);
    exercise_one(Share(1), raw);

    exercise_one(ScheduleCancelAction { time: None }, raw);
    exercise_one(SetReferrerAction { code: String::new() }, raw);
    exercise_one(SetDisplayNameAction { name: String::new() }, raw);
    exercise_one(ReserveRequestWeightAction { weight: 1 }, raw);
    exercise_one(EvmUserModifyAction { using_big_blocks: false }, raw);
    exercise_one(AgentSetAbstractionAction { abstraction: UserAbstraction::Default }, raw);
    exercise_one(UpdateLeverageAction { asset: 0, is_cross: true, leverage: 10 }, raw);
    exercise_one(UpdateIsolatedMarginAction { asset: 0, is_buy: true, ntli: 0 }, raw);
    exercise_one(NoopAction, raw);
    exercise_one(AgentEnableDexAbstractionAction, raw);
    exercise_one(EvmRawTxAction { data: Vec::new() }, raw);
    exercise_one(StartFeeTrialAction { max_fee_rate: 1 }, raw);
    exercise_one(SubAccountTransferAction { sub_account_user: User([0; 20]), is_deposit: true, usd: 1 }, raw);
    exercise_one(VaultTransferAction { vault_address: Address([0; 20]), is_deposit: true, usd: 1 }, raw);
    exercise_one(Cancel { a: 0, o: 1 }, raw);
    exercise_one(CancelAction { cancels: Vec::new() }, raw);
    exercise_one(CancelByCloid { asset: 0, cloid: [0; 16] }, raw);
    exercise_one(CancelByCloidAction { cancels: Vec::new() }, raw);
    exercise_one(LimitOrderWire { tif: Tif::Gtc }, raw);
    exercise_one(TwapCancelWire { a: 0, t: 1 }, raw);
    exercise_one(TwapWire { a: 0, b: true, s: 1, r: false, m: 5, t: false }, raw);
    exercise_one(TopUpStrictIsolatedMarginAction { asset: 0, leverage: 5 }, raw);
    exercise_one(UpdateUserLeverageAction { user: User([0; 20]), asset: 0, leverage: 5 }, raw);
    exercise_one(ApproveBuilderFeeAction { max_fee_rate: String::new(), builder: Address([0; 20]), nonce: 1 }, raw);
    exercise_one(SystemApproveBuilderFeeAction { max_fee_rate: Decibps(1), builder: User([0; 20]) }, raw);
    exercise_one(SystemUsdClassTransferAction { ntl: 1, to_perp: true }, raw);
    exercise_one(CumFunding { all_time: 0, since_open: 0, since_change: 0 }, raw);
    exercise_one(Ownership { fraction: 0, basis: 0 }, raw);
    exercise_one(SubBuilder { builder: User([0; 20]), share: 0 }, raw);
    exercise_one(OrderBuilderInfo { builder: User([0; 20]), fee_rate: Decibps(0), sub_builders: Vec::new() }, raw);
    exercise_one(UserAndNonce { user: User([0; 20]), nonce: Nonce(0) }, raw);
    exercise_one(UserAndUsd { user: User([0; 20]), usd: 0 }, raw);
    exercise_one(DestinationAndUsd { destination: User([0; 20]), usd: 0 }, raw);
    exercise_one(EvmEscrowLimits { max_balance: 0, max_daily: 0 }, raw);
    exercise_one(BucketCounter { n: 0, last_time: 0 }, raw);
    exercise_one(BucketLimits { max_n: 0, duration_secs: 0 }, raw);
    exercise_one(LevelSummary { px: 0, sz: 0, n: 0 }, raw);
    exercise_one(RawMarginTier { lower_bound: 0, max_leverage: MaxLeverage(10) }, raw);
    exercise_one(RawMarginTable { description: String::new(), margin_tiers: Vec::new() }, raw);
    exercise_one(PriorityKey { rate: PriorityRate(0), user: User([0; 20]) }, raw);
    exercise_one(DelayedActionId { time: 0, id: 0 }, raw);
    exercise_one(MultiSigSigners { authorized_users: Vec::new(), threshold: 1 }, raw);
    exercise_one(EvmContract { address: Address([0; 20]), evm_extra_wei_decimals: 0 }, raw);
    exercise_one(OraclePx { px: 0, last_update_time: 0 }, raw);
    exercise_one(Context { height: 0, time: 0, tx_index: 0 }, raw);
    exercise_one(ReserveLegState { balance: 0, index: 0 }, raw);
    exercise_one(UserBalance { total: 0, hold: 0, entry_ntl: 0 }, raw);
    exercise_one(DepositVoteStats { n_votes: 0, total_stake: 0 }, raw);
    exercise_one(FinishedDeposit { user: User([0; 20]), usd: 0, tx_hash: L1TxHash([0; 32]) }, raw);
    exercise_one(EvmUserState { nonce: 0, balance: 0, storage: BTreeMap::new(), touched: BTreeSet::new() }, raw);
}
