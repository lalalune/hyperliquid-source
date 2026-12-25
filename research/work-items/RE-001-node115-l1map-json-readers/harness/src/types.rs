//! Stand-ins with the row sizes and the drop glue of the node's types.
use serde::Deserialize;
use state_map::L1Map;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
/// Actions that a deployer hands to a sub-deployer.
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeAction { RegisterAndAssociateNamedOutcomeFromTemplate, RegisterQuestionFromTemplate, SettleQuestion }
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3Action {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps, SetFundingMultipliers,
    SetMarginModes, SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation, MigrateDexQuoteToken, SetFundingClamps, Hip3Star(StarAction),
}
/// The record that holds the first map; "struct DeployerState with 5 elements".
#[derive(Deserialize)]
pub struct DeployerState { pub at: u64, pub ndo: u64, pub vnm: String, pub a: bool, #[serde(default)] pub sd: OutcomeSets }
#[derive(Deserialize, Default)]
pub struct OutcomeSets(pub L1Map<OutcomeAction, BTreeSet<User>>);
#[cfg(not(w0))]
#[derive(Deserialize, Default)]
pub struct Hip3Sets(pub L1Map<Hip3Action, BTreeSet<User>>);
#[cfg(w0)]
pub type Hip3Sets = L1Map<Hip3Action, BTreeSet<User>>;
/// The record that holds the second map; "struct Hip3Schema with 7 elements".
#[derive(Deserialize)]
pub struct Hip3Schema {
    pub name: String, pub full_name: String, pub deployer: User, #[serde(default)] pub oracle_updater: Option<User>,
    #[serde(default)] pub fee_recipient: Option<User>, #[serde(default)] pub sub_deployers: Hip3Sets, #[serde(default)] pub a: bool,
}
/// A record that holds the third map.
#[derive(Deserialize)]
pub struct Exchange { pub a: Vec<u64>, pub b: String, #[serde(default)] pub r: Reserves, pub c: bool }
#[derive(Deserialize, Default)]
pub struct Reserves(pub L1Map<Spot, ReserveAccumulator>);
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Spot(pub u64);
#[derive(Deserialize)]
pub struct ReserveAccumulator { pub spot: u64, pub order_ntl: u64, pub max_px: f64, pub ema: Average }
/// Decaying average: 48 bytes with an optional 12-byte time.
#[derive(Deserialize)]
pub struct Average { pub num: f64, pub denom: f64, pub decay_duration: f64, pub last_sample_time: Option<Time>, pub n_samples: usize }
#[derive(Deserialize, Clone, Copy)]
pub struct Time(pub NonZeroU32, pub u32, pub u32);
const _: () = assert!(size_of::<(Spot, ReserveAccumulator)>() == 80);
/// Entry of the peer firewall; fields as in RE-001-node115-firewall-ext-27e5f40.
#[derive(Deserialize)]
pub struct FirewallEntry { pub name: String, pub allowed: bool }
#[derive(Deserialize)]
pub struct FirewallIps(pub L1Map<Ipv4Addr, FirewallEntry>);
