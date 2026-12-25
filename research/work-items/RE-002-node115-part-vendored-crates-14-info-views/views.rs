//! Info-api response views over the trading-state types, compiled as their own crate as in the node.
use serde::Serialize;
use std::collections::BTreeSet;
use trading_state_encoders::{L1Map, User, H160};
use trading_state_encoders::votes::OutcomeSubDeployerActionVariant;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")]
pub enum Hip3DeployActionVariant { RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps, SetFundingMultipliers, SetMarginModes, SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation, MigrateDexQuoteToken, SetFundingClamps, #[serde(rename = "hip3Star")] Star(StarAction) }
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct PerpDexMetaView { pub name: String, pub full_name: String, pub deployer: User, pub sub_deployers: L1Map<Hip3DeployActionVariant, BTreeSet<User>> }
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct PerpDexDeployerView { pub deployer: User, pub venue: String, pub sub_deployers: L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>> }
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct MultiSigView { pub authorized_users: BTreeSet<User>, pub threshold: usize }
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TwapTriggerView { pub px: f64, pub above: bool }
#[derive(Serialize)]
pub enum TwapSideView { B, A }
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TwapStateView { pub coin: String, pub user: H160, pub side: TwapSideView, pub sz: f64, pub executed_sz: f64, pub executed_ntl: f64, pub minutes: u64, pub reduce_only: bool, pub randomize: bool, pub timestamp: u64, pub trigger: Option<TwapTriggerView>, pub stop_px: Option<f64> }
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TwapStatesView { pub server_time: u64, pub is_vault: bool, pub user: H160, pub twap_states: L1Map<u64, TwapStateView> }
pub fn all<T: Serialize>() { std::hint::black_box((|x: &T| serde_json::to_vec(x)) as fn(&T) -> serde_json::Result<Vec<u8>>); }
pub fn run() { all::<PerpDexMetaView>(); all::<PerpDexDeployerView>(); all::<MultiSigView>(); all::<TwapStatesView>(); }
