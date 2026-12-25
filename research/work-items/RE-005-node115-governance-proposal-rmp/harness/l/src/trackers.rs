//! Top-level exchange state trackers and metadata records: fee schedule & tracker,
//! funding tracker, perpetual DEX container, agent tracker, token/spot/perp metadata,
//! and reference oracle configuration.
use super::*;
use std::collections::BTreeSet;
use std::num::NonZeroU8;

#[derive(Ser, PartialEq)]
pub struct MmFee {
    pub maker_fraction_cutoff: f64,
    pub add: f64,
}

#[derive(Ser, PartialEq)]
pub struct FeeTiers {
    pub vip: Vec<exch::VipFees>,
    pub mm: Vec<MmFee>,
}

#[derive(Ser, Default, Clone, Copy, PartialEq)]
pub struct Discount(pub f64);

#[derive(Ser, PartialEq)]
pub struct StakeDiscount {
    #[serde(rename = "boms")]
    pub boms: exch::Boms,
    pub discount: Discount,
}

#[derive(Ser, PartialEq)]
pub struct StakeDiscountTiers {
    pub tiers: Vec<StakeDiscount>,
}

#[derive(Ser, PartialEq)]
pub struct FeeSchedule {
    pub rates: exch::FeeRateMap,
    pub tiers: FeeTiers,
    pub referral_discount: f64,
    pub referrer_keep: f64,
    pub destination: User,
    pub extra_destination_fractions: L1Map<User, f64>,
    pub stake_discount_tiers: StakeDiscountTiers,
    pub weigh_spot_volume_double: bool,
}

#[derive(Ser, PartialEq)]
pub struct FeeTracker {
    
    pub fee_schedule: FeeSchedule,
    pub unrewarded_users: BTreeSet<User>,
    pub user_states: exch::SeqMap<User, book::FeeUserState>,
    pub referrer_states: L1Map<User, exch::ReferrerState>,
    pub code_to_referrer: L1Map<String, User>,
    pub referral_bucket_millis: u64,
    #[serde(skip_serializing_if = "is_default")]
    pub total_fees_collected: Ntli,
    #[serde(skip_serializing_if = "is_default")]
    pub total_spot_fees_collected: Ntl,
    #[serde(skip_serializing_if = "is_default")]
    pub collected_builder_fees: L1Map<User, L1Map<Token, Wei>>,
    #[serde(skip_serializing_if = "is_default")]
    pub trials_disabled: bool,
}

#[derive(Ser, PartialEq)]
pub struct FundingTracker {
    pub asset_to_premiums: L1Map<exch::Perp, Vec<f64>>,
    pub override_impact_usd: exch::SeqMap<exch::Perp, Ntl>,
    pub default_clamp: f64,
    pub default_impact_usd: Ntl,
    pub hl_only_perps: BTreeSet<exch::Perp>,
    pub use_binance_formula: bool,
    pub perp_to_funding_multiplier: exch::SeqMap<exch::Perp, f64>,
    pub perp_to_funding_interest_rate: exch::SeqMap<exch::Perp, f64>,
    pub perp_to_funding_clamp: exch::SeqMap<exch::Perp, f64>,
}

#[derive(Ser)]
pub struct PerpDex {
    pub books: book::Books<book::PerpMarket>,
    pub funding_tracker: FundingTracker,
    pub twap_tracker: book::TwapTracker<book::PerpMarket>,
    #[serde(skip_serializing_if = "is_default")]
    pub perp_to_annotation: L1Map<exch::Perp, exch::Annotation>,
}

#[derive(Ser, Default, PartialEq)]
pub struct NonceSetDe(pub BTreeSet<Nonce>);

#[derive(Ser, PartialEq)]
pub struct AgentTracker {
    pub user_to_main_agent: exch::SeqMap<User, agents::MainAgent>,
    #[serde(skip_serializing_if = "is_default")]
    pub user_to_extra_agents: exch::SeqMap<User, Vec<agents::ExtraAgent>>,
    pub agent_to_user: exch::SeqMap<Address, User>,
    #[serde(skip_serializing_if = "is_default")]
    pub address_to_nonce_set: exch::SeqMap<Address, NonceSetDe>,
    #[serde(skip_serializing_if = "is_default")]
    pub user_to_pending_agent_removals: exch::SeqMap<User, (Address, Time)>,
}

#[derive(Ser, PartialEq)]
pub struct SpotInfo {
    pub tokens: votes::SideMap<Token>,
    #[serde(skip_serializing_if = "is_default")]
    pub deploy_time: Time,
}

fn default_005() -> f64 { 0.05 }

#[derive(Ser, PartialEq)]
pub struct ReferenceOracleConfig {
    pub m: votes::ReferenceOracleMode,
    pub n: usize,
    
    pub r: f64,
    #[serde(skip_serializing_if = "is_default")]
    pub k: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub c: bool,
}

#[derive(Ser, PartialEq)]
pub struct ReferenceOracleConfigChange {
    #[serde(skip_serializing_if = "is_default")]
    pub m: Option<votes::ReferenceOracleMode>,
    #[serde(skip_serializing_if = "is_default")]
    pub n: Option<usize>,
    #[serde(skip_serializing_if = "is_default")]
    pub r: Option<f64>,
    #[serde(skip_serializing_if = "is_default")]
    pub k: Option<bool>,
    #[serde(skip_serializing_if = "is_default")]
    pub c: Option<bool>,
}

#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pdi(pub usize);

#[derive(Ser, PartialEq)]
pub struct PerpCoin(pub String);

#[derive(Ser, PartialEq)]
pub struct TokenName(pub String);

#[derive(Ser, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PerpAssetInfo {
    pub sz_decimals: u8,
    pub name: PerpCoin,
    pub margin_table_id: votes::MarginTableId,
    #[serde(skip_serializing_if = "is_default")]
    pub margin_mode: votes::MarginMode,
}

#[derive(Ser, PartialEq)]
pub struct MarginTier {
    pub lower_bound: Ntl,
    pub max_leverage: NonZeroU8,
}

#[derive(Ser, PartialEq)]
pub struct MarginTableSerde {
    pub description: String,
    pub margin_tiers: Vec<MarginTier>,
    #[serde(skip_serializing_if = "is_default")]
    pub collateral_token: Token,
}

#[derive(Ser, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub pdi: Pdi,
    pub margin_table_id_to_margin_table: L1Map<votes::MarginTableId, MarginTableSerde>,
    pub collateral_token: Token,
    pub collateral_token_name: TokenName,
}

#[derive(Ser, PartialEq)]
pub struct TokenInfo {
    #[serde(skip_serializing_if = "is_default")]
    pub deployer: Option<User>,
    pub spec: records::TokenSpec,
    pub spots: Vec<exch::Spot>,
    pub deploy_time: Time,
    pub deploy_gas_wei: Wei,
    pub deploy_gas_token: Token,
    #[serde(skip_serializing_if = "is_default")]
    pub evm_contract: Option<small::EvmContract>,
    #[serde(skip_serializing_if = "is_default")]
    pub full_name: Option<String>,
    #[serde(skip_serializing_if = "is_default")]
    pub seeded_usdc: Option<Wei>,
    pub non_circulating_users: BTreeSet<User>,
    pub deployer_trading_fee_share: records::Decibps,
    #[serde(skip_serializing_if = "is_default")]
    pub frozen_users: BTreeSet<User>,
    #[serde(skip_serializing_if = "is_default")]
    pub annotation: Option<exch::Annotation>,
}

#[derive(Ser, PartialEq)]
pub enum TemplateRole {
    StandaloneOutcome { side_names: votes::SideMap<String> },
    Question,
    QuestionOutcome { parent: votes::TemplateId },
}


#[derive(Ser, PartialEq)]
pub struct VaultOwnership {
    #[serde(rename = "f")]
    pub f: f64,
    #[serde(rename = "b")]
    pub b: Ntl,
}

#[derive(Ser, PartialEq)]
pub struct VaultUserState {
    #[serde(rename = "o")]
    pub o: VaultOwnership,
    #[serde(rename = "n")]
    pub n: Ntli,
    #[serde(rename = "v")]
    pub v: Time,
    #[serde(rename = "l")]
    pub l: Time,
}

#[derive(Ser, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultParentData {
    pub child_addresses: BTreeSet<User>,
}

#[derive(Ser, PartialEq)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent {
        #[serde(rename = "childAddresses")]
        child_addresses: BTreeSet<User>,
    },
}

#[derive(Ser, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum VaultStatus {
    #[default]
    Enabled,
    Blocked,
}

fn default_true() -> bool { true }
fn default_lockup() -> Duration { Duration::new(345600.0).unwrap() }

#[derive(Ser, PartialEq)]
pub struct Vault {
    pub name: String,
    pub description: String,
    pub create_time: Time,
    
    pub vault_user: User,
    pub leader: User,
    pub user_states: L1Map<User, VaultUserState>,
    pub leader_commission: f64,
    pub is_closed: bool,
    
    pub lockup_duration: Duration,
    
    pub allow_deposits: bool,
    pub relationship: VaultRelationship,
    #[serde(skip_serializing_if = "is_default")]
    pub always_close_on_withdraw: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub s: VaultStatus,
}


#[derive(Ser, Default, PartialEq)]
pub struct AbstractionReturns(pub BTreeSet<User>);

#[derive(Ser, PartialEq)]
pub struct UserStates {
    pub user_to_state: exch::SeqMap<User, book::PerpUserState>,
    pub users_with_positions: BTreeSet<User>,
    pub check_all_users_for_liquidatables: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub open_order_tracker: book::OpenOrderTracker,
    #[serde(skip_serializing_if = "is_default")]
    pub asset_to_oi_szi: L1Map<exch::Perp, Szi>,
    #[serde(skip_serializing_if = "is_default")]
    pub ar: AbstractionReturns,
}



pub fn run() {
    all::<MmFee>();
    all::<FeeTiers>();
    all::<StakeDiscount>();
    all::<StakeDiscountTiers>();
    all::<FeeSchedule>();
    all::<FeeTracker>();
    all::<FundingTracker>();
    all::<PerpDex>();
    all::<AgentTracker>();
    all::<SpotInfo>();
    all::<ReferenceOracleConfig>();
    all::<ReferenceOracleConfigChange>();
    all::<PerpAssetInfo>();
    all::<MarginTier>();
    all::<MarginTableSerde>();
    all::<PerpMeta>();
    all::<TokenInfo>();
    all::<TemplateRole>();
    all::<VaultOwnership>();
    all::<VaultUserState>();
    all::<VaultParentData>();
    all::<VaultRelationship>();
    all::<Vault>();
    all::<AbstractionReturns>();
    all::<UserStates>();
}
