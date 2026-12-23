//! Top-level exchange state trackers and metadata records: fee schedule & tracker,
//! funding tracker, perpetual DEX container, agent tracker, token/spot/perp metadata,
//! and reference oracle configuration.
use super::*;
use std::collections::BTreeSet;
use std::num::NonZeroU8;

#[derive(Clone, De)]
pub struct MmFees {
    pub maker_fraction_cutoff: f64,
    pub add: f64,
}

#[derive(Clone, De)]
pub struct FeeTiers {
    pub vip: Vec<exch::VipFees>,
    pub mm: Vec<MmFees>,
}

#[derive(De, Default, Clone, Copy)]
pub struct Discount(pub f64);

#[derive(Clone, De)]
pub struct StakeDiscount {
    #[serde(rename = "boms", alias = "boms_staked", alias = "bps_of_max_supply_staked")]
    pub boms: exch::Boms,
    pub discount: Discount,
}

#[derive(Clone, De)]
pub struct StakeDiscountTiers {
    pub tiers: Vec<StakeDiscount>,
}

#[derive(Clone, De)]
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

#[derive(Clone, De)]
pub struct FeeTracker {
    #[serde(alias = "fees")]
    pub fee_schedule: FeeSchedule,
    pub unrewarded_users: BTreeSet<User>,
    pub user_states: exch::SeqMap<User, book::FeeUserState>,
    pub referrer_states: L1Map<User, exch::ReferrerState>,
    pub code_to_referrer: L1Map<String, User>,
    pub referral_bucket_millis: u64,
    #[serde(default)]
    pub total_fees_collected: UsdcNtli,
    #[serde(default)]
    pub total_spot_fees_collected: UsdcNtl,
    #[serde(default)]
    pub collected_builder_fees: L1Map<User, L1Map<Token, Wei>>,
    #[serde(default)]
    pub trials_disabled: bool,
}

#[derive(Clone, De)]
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

#[derive(Clone, De)]
pub struct PerpDex {
    pub books: book::Books<book::PerpMarket>,
    pub funding_tracker: FundingTracker,
    pub twap_tracker: book::TwapTracker<book::PerpMarket>,
    #[serde(default)]
    pub perp_to_annotation: L1Map<exch::Perp, exch::Annotation>,
}

#[derive(Clone, De, Default)]
pub struct NonceSetDe(pub BTreeSet<Nonce>);

#[derive(Clone, De)]
pub struct AgentTracker {
    pub user_to_main_agent: exch::SeqMap<User, agents::MainAgent>,
    #[serde(default)]
    pub user_to_extra_agents: exch::SeqMap<User, Vec<agents::ExtraAgent>>,
    pub agent_to_user: exch::SeqMap<Address, User>,
    #[serde(default)]
    pub address_to_nonce_set: exch::SeqMap<Address, NonceSetDe>,
    #[serde(default)]
    pub user_to_pending_agent_removals: exch::SeqMap<User, (Address, Time)>,
}

#[derive(Clone, De)]
pub struct SpotInfo {
    pub tokens: votes::SideMap<Token>,
    #[serde(default)]
    pub deploy_time: Time,
}

fn default_005() -> f64 { 0.05 }

#[derive(Clone, De)]
pub struct ReferenceOracleConfig {
    pub m: votes::ReferenceOracleMode,
    pub n: usize,
    #[serde(default = "default_005")]
    pub r: f64,
    #[serde(default)]
    pub k: bool,
    #[serde(default)]
    pub c: bool,
}

#[derive(Clone, De)]
pub struct ReferenceOracleConfigChange {
    #[serde(default)]
    pub m: Option<votes::ReferenceOracleMode>,
    pub n: Option<usize>,
    #[serde(default)]
    pub r: Option<f64>,
    #[serde(default)]
    pub k: Option<bool>,
    #[serde(default)]
    pub c: Option<bool>,
}

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pdi(pub usize);

#[derive(Clone, De)]
pub struct PerpCoin(pub String);

#[derive(De)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenName(pub String);

#[derive(Clone, De)]
#[serde(rename_all = "camelCase")]
pub struct PerpAssetInfo {
    pub sz_decimals: u8,
    pub name: PerpCoin,
    pub margin_table_id: votes::MarginTableId,
    #[serde(default)]
    pub margin_mode: votes::MarginMode,
}

#[derive(Clone, De)]
pub struct MarginTierSerde {
    pub lower_bound: Ntl,
    pub max_leverage: oracle_hip3::MaxLeverage,
    pub maintenance_deduction: Ntl,
}

#[derive(Clone, De)]
pub struct MarginTableSerde {
    pub description: String,
    pub margin_tiers: Vec<MarginTierSerde>,
    #[serde(default)]
    pub collateral_token: Token,
}

#[derive(Clone, De)]
#[serde(rename_all = "camelCase")]
pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub pdi: Pdi,
    pub margin_table_id_to_margin_table: L1Map<votes::MarginTableId, MarginTableSerde>,
    pub collateral_token: Token,
    pub collateral_token_name: TokenName,
}

#[derive(Clone, De)]
pub struct TokenInfo {
    pub deployer: Option<User>,
    pub spec: records::TokenSpec,
    pub spots: Vec<exch::Spot>,
    pub deploy_time: Time,
    pub deploy_gas_wei: Wei,
    pub deploy_gas_token: Token,
    #[serde(default)]
    pub evm_contract: Option<small::EvmContract>,
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub seeded_usdc: Option<Wei>,
    pub non_circulating_users: BTreeSet<User>,
    pub deployer_trading_fee_share: records::Decibps,
    #[serde(default)]
    pub frozen_users: Option<BTreeSet<User>>,
    #[serde(default)]
    pub annotation: Option<exch::Annotation>,
}

#[derive(Clone, De)]
pub enum TemplateRole {
    StandaloneOutcome { side_names: votes::SideMap<String> },
    Question,
    QuestionOutcome { parent: votes::TemplateId },
}


#[derive(Clone, De)]
pub struct VaultOwnership {
    #[serde(rename = "f", alias = "fraction")]
    pub f: f64,
    #[serde(rename = "b", alias = "basis")]
    pub b: Ntl,
}

#[derive(Clone, De)]
pub struct VaultUserState {
    #[serde(rename = "o", alias = "ownership")]
    pub o: VaultOwnership,
    #[serde(rename = "n", alias = "net_ledger_change")]
    pub n: Ntli,
    #[serde(rename = "v", alias = "vault_entry_time")]
    pub v: Time,
    #[serde(rename = "l", alias = "last_deposit_time")]
    pub l: Time,
}

#[derive(Clone, De)]
#[serde(rename_all = "camelCase")]
pub struct VaultParentData {
    pub child_addresses: BTreeSet<User>,
}

#[derive(Clone, De)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent {
        #[serde(rename = "childAddresses")]
        child_addresses: BTreeSet<User>,
    },
}

#[derive(Clone, De, Default)]
#[serde(rename_all = "camelCase")]
pub enum VaultStatus {
    #[default]
    Enabled,
    Blocked,
}

fn default_true() -> bool { true }
fn default_lockup() -> Duration { Duration::new(345600.0).unwrap() }

#[derive(Clone, De)]
pub struct Vault {
    pub name: String,
    pub description: String,
    pub create_time: Time,
    #[serde(alias = "pool_user")]
    pub vault_user: User,
    pub leader: User,
    pub user_states: L1Map<User, VaultUserState>,
    pub leader_commission: f64,
    pub is_closed: bool,
    pub lockup_duration: Duration,
    #[serde(default = "default_true")]
    pub allow_deposits: bool,
    pub relationship: VaultRelationship,
    #[serde(default)]
    pub always_close_on_withdraw: bool,
    #[serde(default)]
    pub s: VaultStatus,
}


#[derive(Clone, De, Default)]
pub struct AbstractionReturns(pub BTreeSet<User>);

#[derive(Clone, De)]
pub struct UserStates {
    pub user_to_state: exch::SeqMap<User, book::PerpUserState>,
    pub users_with_positions: BTreeSet<User>,
    pub check_all_users_for_liquidatables: bool,
    #[serde(alias = "asset_to_oi", default)]
    pub asset_to_oi_szi: L1Map<exch::Perp, Szi>,
    #[serde(default)]
    pub open_order_tracker: book::OpenOrderTracker,
    #[serde(default)]
    pub ar: AbstractionReturns,
}

fn both<T: de::DeserializeOwned>(b: &[u8]) {
    use_it::<T>(b);
    use_it::<Option<T>>(b);
}

pub fn run(b: &[u8]) {
    both::<MmFees>(b);
    both::<FeeTiers>(b);
    both::<StakeDiscount>(b);
    both::<StakeDiscountTiers>(b);
    both::<FeeSchedule>(b);
    both::<FeeTracker>(b);
    both::<FundingTracker>(b);
    both::<PerpDex>(b);
    both::<AgentTracker>(b);
    both::<SpotInfo>(b);
    both::<ReferenceOracleConfig>(b);
    both::<ReferenceOracleConfigChange>(b);
    both::<PerpAssetInfo>(b);
    both::<MarginTierSerde>(b);
    both::<MarginTableSerde>(b);
    both::<PerpMeta>(b);
    both::<TokenInfo>(b);
    both::<TemplateRole>(b);
    both::<VaultOwnership>(b);
    both::<VaultUserState>(b);
    both::<VaultParentData>(b);
    both::<VaultRelationship>(b);
    both::<Vault>(b);
    both::<AbstractionReturns>(b);
    both::<UserStates>(b);
}
