//! Signed DEX deployment in the #115 block action path.
//!
//! Only registered, newly created HIP-3 markets are represented here. Their
//! books and position sets start empty. This engine does not accept trades
//! on them. A fresh halt therefore has no settlement records to process.
//! See RE-007-i3920-node-deployment for the scope and observed action order.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use action_dispatch::accounts::decimal_f64;
use action_dispatch::deployer_oracle::Submitted;
use action_dispatch::checks::{AdmissionKey, Selection, TradingState};
use action_dispatch::gossip_bid::Slot;
use action_dispatch::schedule_cancel::Volumes;
use action_dispatch::selection::{DispatchError, HandlerContext};
use action_wire::Address;
use action_wire::user::nested::{NestedAction, perp::*};
use clearinghouse::margin_table_registration::{
    RawMarginTable, RawMarginTier, RegistrationError as TableError,
};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use dex_registry::disabled_state_codec::DisabledState;
use dex_registry::registry::{
    self, AssetRegistration, AssetRegistrationRoute, CreationInputs, CreationNames, DexRegistry,
    FeeRecipientAccount, MarginModeError, NewPair, Pdi, PerpDexSlot, RegisterAssetVariant, RegistrationAssetStep, RegistrationContext,
    RegistrationError, RegistrationFee, RegistryError,
    admission::{self, Admission, RegistrationFailure},
    asset::{AssetMetadata, AssetRecord},
    deployer_fees::{DeployerFeeChange, DeployerFeeError, fee_change_interval_secs},
    funding::{FundingSetting, FundingValueError, FundingValues},
    margin_table_ids::{InsertTableError, MarginTableIdError},
    oracle::{AppendError, Clearinghouse},
    tables::{IndexedMetadata, MarginTables},
};
#[cfg(test)]
use dex_registry::schema::Hip3Schema;
use dex_registry::schema::{DexMetadata, Hip3Limits, Hip3StarState, Hip3State, WireMode};
use dex_registry::sub_deployers::{Hip3DeployAction, SubDeployerChange};
use exchange::annotation::{self, Annotation};
use exchange::clock::ExchangeTime;
use exchange::orchestrator::PerpDexClearinghouse;
use exchange::halt::{TAG_COIN_TOO_LONG, TAG_RECENT_SETTLEMENT, TAG_UNKNOWN_COIN, TAG_UNKNOWN_DEX};
use exchange::stake_requirement::{
    Chain, Hip3DexStakeEntry, Hip3StakeStateTag, SpotQuoteTokenStakeEntry, StakeCheckOutcome,
    StakeRequirement, TAG_OK, UserStakeSnapshot, check_stake_requirement, pre_deploy_refusal,
};
use global_constants::ChainName;
use node115_staking::delegation::DelegationState;
use node115_staking::withdrawal_queue::WithdrawalQueueState;

use crate::delegation;
use crate::l1_validators::L1Validators;
use crate::perp_ledger::{PerpLedger, exchange_time};
use crate::quote_tokens::QuoteTokenState;
use crate::register_asset_fee::{RegistrationCharge, pay_registration_fee};
use crate::spot_deployment::{self, SpotMarketInputs};
use crate::spot_deploy::Cancels;
use crate::spot_token_actions;
use crate::spot_token_deployment::{self, SpotTokenInputs};
use crate::sub_accounts::{SubAccounts, moment};
use crate::user_vaults::Vaults;

mod checkpoint;
pub mod margin_tables;
mod migration;
mod oracle_update;
mod validator_votes;

/// Exchange inputs not carried by the signed action or the existing ledgers.
/// An absent configuration never grants an action. Inside a supplied snapshot
/// the missing account class uses the static record at 0x64fd9b0.
#[derive(Clone, Debug)]
pub struct DeployInputs {
    pub limits: Hip3Limits,
    pub auction: Option<Auction>,
    pub require_isolated: bool,
    pub class_4_open: bool,
    pub other_classes_open: bool,
    /// User row +0x3c, independent of the deployment class at +0x3d.
    pub classes: BTreeMap<Address, u8>,
    pub deployment_classes: BTreeMap<Address, Option<bool>>,
    pub aqav2_roles: BTreeSet<Address>,
    pub active_outcome_deployers: BTreeSet<Address>,
    /// Additional name sets searched by the creation constructor.
    pub names_68: BTreeSet<String>,
    /// Deployer labels of which only the text is known. The others: `TokenRecords::deployer_labels`.
    pub names_38: BTreeSet<String>,
}

/// The registration context at +0x3a40 and its time and price fields.
#[derive(Clone, Copy, Debug)]
pub struct Auction {
    pub context: RegistrationContext,
    pub bucket_millis: u64,
    pub bucket_id: u64,
    pub start_price: u64,
    pub floor: u64,
}

type House = Clearinghouse<IndexedMetadata<margin_tables::Table>>;

/// State paired with a registered PerpDex. The IDs of its halted assets are
/// `house.tracked` (row +0x4c8). An asset starts in this set.
#[derive(Debug)]
pub struct Market {
    pub collateral: u64,
    pub house: House,
    /// Last change of the prices by the deployer (row +0x4fc, equal to +0x4f0).
    pub oracle_time: ExchangeTime,
    /// Values set by the deployer. The funding of these markets does not run here.
    pub funding: FundingValues,
    /// By global asset ID (map +0x1e0 of the 0x200-byte row).
    pub annotations: BTreeMap<u64, Annotation>,
}

impl Market {
    pub fn halted(&self) -> &BTreeSet<u64> {
        static NONE: BTreeSet<u64> = BTreeSet::new();
        self.house.tracked.as_ref().unwrap_or(&NONE)
    }

    fn halted_mut(&mut self) -> &mut BTreeSet<u64> {
        self.house.tracked.get_or_insert_default()
    }
}

/// The Main slot is only an index of names used by Star admission. Its
/// authoritative markets live in PerpLedger. No second copy is persisted.
#[derive(Debug)]
pub struct Deployment {
    pub inputs: DeployInputs,
    pub spot_market: Option<SpotMarketInputs>,
    pub spot_tokens: Option<SpotTokenInputs>,
    registry: DexRegistry<Market>,
}

impl Deployment {
    pub fn new(inputs: DeployInputs, spot_market: Option<SpotMarketInputs>) -> Self {
        let mut registry = DexRegistry::new();
        let main = DexMetadata::Main {
            asset_to_recent_oi: Vec::new(),
            override_max_oi_per_second: Vec::new(),
            reset_recent_oi_bucket_guard: Default::default(),
            assets_at_open_interest_cap: Default::default(),
        };
        let house = Clearinghouse {
            metadata: IndexedMetadata {
                assets: AssetMetadata {
                    pdi: Pdi::MAIN,
                    records: Vec::new(),
                },
                tables: MarginTables::Flat(Default::default()),
            },
            oracle: Vec::new(),
            tracked: None,
            overrides: None,
        };
        registry
            .register_main(
                main,
                Market {
                    collateral: 0,
                    house,
                    oracle_time: exchange_time(0).expect("epoch"),
                    funding: FundingValues::default(),
                    annotations: BTreeMap::new(),
                },
            )
            .expect("empty registry");
        Self {
            inputs,
            spot_market,
            spot_tokens: None,
            registry,
        }
    }

    pub fn dex(&self, name: &str) -> Option<&PerpDexSlot<Market>> {
        let pdi = self.registry.pdi_by_name(name)?;
        if pdi.is_main() {
            return None;
        }
        self.registry.get(pdi).ok()
    }

    #[cfg(test)]
    pub(crate) fn funding_for_test(&mut self, name: &str) -> &mut FundingValues {
        let pdi = self.registry.pdi_by_name(name).unwrap();
        &mut self.registry.get_mut(pdi).unwrap().clearinghouse.funding
    }

    #[cfg(test)]
    pub(crate) fn row_for_test(&mut self, name: &str) -> &mut PerpDexSlot<Market> {
        let pdi = self.registry.pdi_by_name(name).unwrap();
        self.registry.get_mut(pdi).unwrap()
    }

    /// A DEX without assets at the end of the list.
    #[cfg(test)]
    pub(crate) fn add_for_test(&mut self, name: &str) {
        let pdi = Pdi(self.registry.len());
        let house = Clearinghouse {
            metadata: IndexedMetadata {
                assets: AssetMetadata { pdi, records: Vec::new() },
                tables: margin_tables::seed(0),
            },
            oracle: Vec::new(),
            tracked: None,
            overrides: None,
        };
        let state = new_state(exchange_time(0).expect("epoch"));
        let NewPair { clearinghouse, limits, state, .. } = new_pair(0, house, self.inputs.limits, state, false);
        let schema = Hip3Schema {
            name: name.into(),
            full_name: String::new(),
            deployer: [0; 20],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: BTreeMap::new(),
            sub_deployers: Default::default(),
        };
        let metadata = DexMetadata::Hip3 {
            limits,
            schema: Box::new(schema),
            state,
            backstop_liquidator_state: None,
            ss: None,
            df: None,
        };
        self.registry.register_hip3(metadata, clearinghouse).unwrap();
    }

    pub fn hip3_dexes(&self) -> impl Iterator<Item = &PerpDexSlot<Market>> {
        self.registry.iter().skip(1)
    }
}

/// Block inputs shared by both deploy selectors. Balances, delegation,
/// pending withdrawals, account volumes and validators are read at the action.
pub(crate) struct Block<'a> {
    /// Account checked by the dispatch wrapper, after aliases and leaders.
    pub effective_user: Address,
    pub staking_links: &'a BTreeMap<Address, node115_staking::link_staking_state::Link>,
    pub chain: ChainName,
    pub now: ExchangeTime,
    pub perps: &'a PerpLedger,
    pub sub_accounts: &'a SubAccounts,
    pub volumes: &'a Volumes,
    pub withdrawals: &'a WithdrawalQueueState,
    pub delegations: &'a DelegationState,
    pub validators: &'a L1Validators,
    /// Accounts and vaults as the earlier actions of the block left them.
    pub main: &'a PerpDexClearinghouse,
    pub vaults: &'a Vaults,
}

/// A new HIP-3 clearinghouse. Its tables take the collateral index as their
/// last word (`0x447f01b`, row +0x58).
fn new_house(input: CreationInputs<'_>) -> House {
    let made = Clearinghouse::for_creation(input);
    Clearinghouse {
        metadata: IndexedMetadata {
            assets: made.metadata.assets,
            tables: margin_tables::seed(input.collateral),
        },
        oracle: made.oracle,
        tracked: made.tracked,
        overrides: made.overrides,
    }
}

fn new_state(now: ExchangeTime) -> Hip3State {
    Hip3State {
        last_settlement_time: exchange_time(0).expect("epoch").into(),
        deploy_time: now.into(),
        n_reserve_deployments_used: 0,
        disabled_state: DisabledState::Na,
        m: false,
    }
}

fn new_pair(
    collateral: u64,
    house: House,
    limits: Hip3Limits,
    state: Hip3State,
    star: bool,
) -> NewPair<Market> {
    let ss = star.then(|| {
        let mut data = Vec::new();
        Hip3StarState::default().encode_msgpack(WireMode::Map, &mut data);
        data
    });
    NewPair {
        clearinghouse: Market {
            collateral,
            house,
            oracle_time: exchange_time(0).expect("epoch"),
            funding: FundingValues::default(),
            annotations: BTreeMap::new(),
        },
        limits,
        state,
        ss,
        backstop_liquidator_state: None,
        df: None,
    }
}

/// The tokens that a new DEX can have as collateral.
fn enabled(quotes: &QuoteTokenState) -> Vec<u64> {
    let on = quotes.status.iter().filter(|(_, status)| **status == 0);
    on.map(|(&id, _)| id as u64).collect()
}

fn index_main(main: &mut House, perps: &PerpLedger) {
    main.metadata.assets.records = perps
        .markets
        .iter()
        .map(|m| AssetRecord {
            name: m.name.as_bytes().to_vec(),
            decimals: m.sz_decimals,
            key: m.margin_table,
            flag: 0,
        })
        .collect();
}

pub(crate) fn network(chain: ChainName) -> Chain {
    match chain {
        ChainName::Local => Chain::Local,
        ChainName::Sandbox => Chain::Sandbox,
        ChainName::Testnet => Chain::Testnet,
        ChainName::Mainnet => Chain::Mainnet,
    }
}

impl Block<'_> {
    fn linked(&self, user: &Address) -> bool {
        self.staking_links
            .get(user)
            .is_some_and(|link| link.tag != 0)
    }

    fn values(&self, user: Address) -> impl Iterator<Item = u64> + '_ {
        std::iter::once(user)
            .chain(
                self.sub_accounts
                    .of(&user)
                    .iter()
                    .map(|child| child.address),
            )
            .map(|account| self.volumes.aggregate(account).scaled)
    }

    fn stake(
        &self,
        inputs: &DeployInputs,
        registry: &DexRegistry<Market>,
        user: Address,
        additional: Option<StakeRequirement>,
        quotes: &[SpotQuoteTokenStakeEntry<ExchangeTime>],
    ) -> u16 {
        let liquid = self
            .withdrawals
            .user_balances
            .get(&user)
            .copied()
            .unwrap_or(0);
        let delegated = delegation::delegated(self.delegations, &user);
        let pending = self
            .withdrawals
            .pending_by_user
            .get(&user)
            .map_or(0, |r| r.pending_wei);
        let active_stake = liquid
            .checked_add(delegated)
            .map(|v| v.saturating_sub(pending));
        let perp_dexs = registry
            .iter()
            .filter_map(|row| {
                let DexMetadata::Hip3 { schema, state, .. } = &row.metadata else {
                    return None;
                };
                let state_tag = match state.disabled_state {
                    DisabledState::Na => Hip3StakeStateTag::Active0,
                    DisabledState::UserDisabled => Hip3StakeStateTag::DisabledPendingCooldown,
                    DisabledState::ValidatorDisabled => Hip3StakeStateTag::Active2,
                    DisabledState::M => Hip3StakeStateTag::Disabled,
                };
                Some(Hip3DexStakeEntry {
                    is_hip3: true,
                    deployer: schema.deployer,
                    state_tag,
                    // +0x45c is deployment time, even after a disable.
                    disabled_at_secs: (state.disabled_state == DisabledState::UserDisabled)
                        .then(|| state.deploy_time.into()),
                })
            })
            .collect();
        let snapshot = UserStakeSnapshot {
            user,
            now_secs: self.now,
            active_stake,
            perp_dexs,
            spot_quote_tokens: quotes.to_vec(),
            account_disallowed_for_deploy: self.linked(&user),
            account_and_sub_account_values: self.values(user).collect(),
            in_special_user_set: inputs.aqav2_roles.contains(&user),
            is_active_outcome_deployer: inputs.active_outcome_deployers.contains(&user),
        };
        match check_stake_requirement(network(self.chain), &snapshot, additional) {
            StakeCheckOutcome::Ok { tag, .. } | StakeCheckOutcome::Rejected { tag, .. } => tag,
        }
    }
}

impl DeployInputs {
    fn class(&self, user: Address) -> (u8, bool, bool) {
        let class = self
            .classes
            .get(&user)
            .copied()
            .unwrap_or(registry::DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE);
        (class, self.class_4_open, self.other_classes_open)
    }
}

#[derive(Debug)]
pub(crate) enum Request {
    Register {
        dex: String,
        max_gas: Option<u64>,
        record: AssetRecord,
        price: String,
        schema: Option<Schema>,
    },
    Halt {
        coin: String,
        halted: bool,
    },
    Disable(String),
    FeeRecipient(String, Address),
    Delegate(String, Vec<SubDeployerChange>),
    OpenInterestCaps(BTreeMap<String, Option<u64>>),
    MarginModes(BTreeMap<String, u8>),
    MarginTableIds(BTreeMap<String, u32>),
    InsertTable(String, RawMarginTable),
    SetOracle(String, Submitted),
    /// The names of the old and the new DEX.
    Migrate(String, String, Schema),
    Funding(FundingSetting, BTreeMap<String, String>),
    /// Scale text and growth mode.
    DeployerFees(BTreeMap<String, (String, bool)>),
    Annotate {
        coin: String,
        category: String,
        description: String,
        display_name: Option<String>,
        keywords: Vec<String>,
    },
}

#[derive(Debug)]
pub(crate) struct Schema {
    full_name: String,
    collateral: u64,
    updater: Option<Address>,
    star: bool,
}

impl From<DexSchema<'_>> for Schema {
    fn from(s: DexSchema<'_>) -> Self {
        Self {
            full_name: s.full_name.into(),
            collateral: s.collateral_token,
            updater: s.oracle_updater,
            star: s.is_star,
        }
    }
}

fn mode_byte(mode: MarginMode) -> u8 {
    match mode {
        MarginMode::Normal => 0,
        MarginMode::NoCross => 1,
        MarginMode::StrictIsolated => 2,
    }
}

// The target's walks see the keys of a map in byte order. Until the outer
// deserializer's duplicate handling is established, decline an ambiguous
// wire list.
fn unique<V>(entries: Vec<(&str, V)>) -> Option<BTreeMap<String, V>> {
    let mut map = BTreeMap::new();
    for (coin, value) in entries {
        if map.insert(coin.to_owned(), value).is_some() {
            return None;
        }
    }
    Some(map)
}

impl Request {
    fn funding(setting: FundingSetting, entries: Vec<(&str, &str)>) -> Option<Self> {
        let texts = entries
            .into_iter()
            .map(|(coin, text)| (coin, text.to_owned()));
        Some(Self::Funding(setting, unique(texts.collect())?))
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let NestedAction::PerpDeploy(action) = NestedAction::decode(bytes)? else {
            return None;
        };
        Some(match action {
            PerpDeploy::RegisterAsset(r) => {
                let a = r.asset_request;
                Self::Register {
                    dex: r.dex.into(),
                    max_gas: r.max_gas,
                    schema: r.schema.map(Into::into),
                    price: a.oracle_px.into(),
                    record: AssetRecord {
                        name: a.coin.as_bytes().to_vec(),
                        key: a.margin_table_id,
                        decimals: a.sz_decimals,
                        flag: RegisterAssetVariant::RegisterAsset
                            .record_flag(u8::from(a.only_isolated)),
                    },
                }
            }
            PerpDeploy::RegisterAsset2(r) => {
                let a = r.asset_request;
                Self::Register {
                    dex: r.dex.into(),
                    max_gas: r.max_gas,
                    schema: r.schema.map(Into::into),
                    price: a.oracle_px.into(),
                    record: AssetRecord {
                        name: a.coin.as_bytes().to_vec(),
                        key: a.margin_table_id,
                        decimals: a.sz_decimals,
                        flag: RegisterAssetVariant::RegisterAsset2
                            .record_flag(mode_byte(a.margin_mode)),
                    },
                }
            }
            PerpDeploy::HaltTrading(r) => Self::Halt {
                coin: r.coin.into(),
                halted: r.is_halted,
            },
            PerpDeploy::DisableDex(name) => Self::Disable(name.into()),
            PerpDeploy::SetFeeRecipient(r) => Self::FeeRecipient(r.dex.into(), r.fee_recipient),
            PerpDeploy::SetOpenInterestCaps(entries) => Self::OpenInterestCaps(unique(entries)?),
            PerpDeploy::SetMarginModes(entries) => {
                let bytes = entries.into_iter().map(|(coin, mode)| (coin, mode_byte(mode)));
                Self::MarginModes(unique(bytes.collect())?)
            }
            PerpDeploy::SetMarginTableIds(entries) => Self::MarginTableIds(unique(entries)?),
            PerpDeploy::InsertMarginTable(r) => {
                let tiers = r.margin_table.margin_tiers.into_iter().map(|tier| {
                    Some(RawMarginTier {
                        lower_bound: tier.lower_bound,
                        // The target's field is nonzero, so 0 does not decode.
                        max_leverage: tier.max_leverage.try_into().ok()?,
                    })
                });
                let table = RawMarginTable {
                    description: r.margin_table.description.into(),
                    margin_tiers: tiers.collect::<Option<_>>()?,
                };
                Self::InsertTable(r.dex.into(), table)
            }
            PerpDeploy::SetOracle(r) => {
                let texts = |pairs: Vec<action_wire::user::nested::PricePair<'_>>| {
                    unique(pairs.into_iter().map(|pair| (pair.0, pair.1.to_owned())).collect())
                };
                let submitted = Submitted {
                    oracle: texts(r.oracle_pxs)?,
                    marks: r.mark_pxs.into_iter().map(texts).collect::<Option<_>>()?,
                    external: texts(r.external_perp_pxs)?,
                };
                Self::SetOracle(r.dex.into(), submitted)
            }
            PerpDeploy::MigrateDexQuoteToken(r) => {
                Self::Migrate(r.dex.into(), r.new_dex.into(), r.schema.into())
            }
            PerpDeploy::SetFundingMultipliers(e) => Self::funding(FundingSetting::Multiplier, e)?,
            PerpDeploy::SetFundingInterestRates(e) => {
                Self::funding(FundingSetting::InterestRate, e)?
            }
            PerpDeploy::SetFundingClamps(e) => Self::funding(FundingSetting::Clamp, e)?,
            PerpDeploy::SetDeployerFees(fees) => {
                let fees = fees
                    .into_iter()
                    .map(|(coin, fee)| (coin, (fee.scale.to_owned(), fee.growth_mode)));
                Self::DeployerFees(unique(fees.collect())?)
            }
            PerpDeploy::SetPerpAnnotation(a) => Self::Annotate {
                coin: a.coin.into(),
                category: a.category.into(),
                description: a.description.into(),
                display_name: a.display_name.map(Into::into),
                keywords: a.keywords.into_iter().map(Into::into).collect(),
            },
            PerpDeploy::SetSubDeployers(d) => {
                let mut changes = Vec::with_capacity(d.sub_deployers.len());
                for change in d.sub_deployers {
                    // The two wire enums follow the inner and outer jump tables.
                    let tag = match change.variant {
                        Permission::Hip3Star(p) => p as u8,
                        Permission::Dex(p) => 8 + p as u8,
                    };
                    changes.push(SubDeployerChange {
                        action: Hip3DeployAction::from_tag(tag)?,
                        user: change.user,
                        allowed: change.allowed,
                    });
                }
                Self::Delegate(d.dex.into(), changes)
            }
            _ => return None,
        })
    }
}

// Only observed handler statuses become action rejections. An inconsistent
// internal PDI or a missing input refuses the block and restores its ledgers.
#[derive(Debug)]
enum Failure {
    Tag(u16),
    Refuse(String),
}

impl From<RegistryError> for Failure {
    fn from(error: RegistryError) -> Self {
        use RegistryError::*;
        Self::Tag(match error {
            DexNameTooLong => 0x158,
            UnknownCollateral => 0xfa,
            RegistrationModeDenied => 0x91,
            NonzeroCollateralDenied => 0x101,
            TooManyPerpDexes
            | DeployerAlreadyRegistered
            | UnsupportedCollateral
            | InvalidDexName(_)
            | InvalidDexFullNameLength
            | DuplicateDexName(_)
            | RegistryLengthMismatch
            | NoReserveDeploymentsRemaining
            | ReserveUnavailableForMain
            | DexNotDisabled
            | DexAlreadyMigrated => 0xf0,
            DexRegistrationMismatch | MainDexMigration => TAG_UNKNOWN_DEX,
            RegistrationValueTooLarge => 0x154,
            RegistrationContextAbsent => 0x190,
            InvalidFeeRecipient => 0x179,
            RegistrationClassDenied => 0x180,
            RegistrationOwnerMismatch | UnauthorizedDeployer => 0xf4,
            DexDisabled(_) => 0x178,
            RegistrationPriceClosed => 0x18c,
            RegistrationChargeUnaffordable => 0x18f,
            other => return Self::Refuse(format!("DEX registry: {other:?}")),
        })
    }
}

impl From<MarginModeError> for Failure {
    fn from(error: MarginModeError) -> Self {
        use MarginModeError::*;
        Self::Tag(match error {
            Coins(e) => e.tag(),
            CrossNotSupported | NormalModeFixed => 0xf0,
            Registry(e) => return e.into(),
        })
    }
}

impl From<MarginTableIdError> for Failure {
    fn from(error: MarginTableIdError) -> Self {
        match error {
            MarginTableIdError::Coins(error) => Self::Tag(error.tag()),
            MarginTableIdError::Registry(error) => error.into(),
            MarginTableIdError::UnknownTable(_) => Self::Tag(0x16a),
            // The target stops here, so no result of this block exists.
            MarginTableIdError::EmptyTable => {
                Self::Refuse("margin table 0 replaces or is replaced by a table with tiers".into())
            }
        }
    }
}

impl From<InsertTableError<TableError>> for Failure {
    fn from(error: InsertTableError<TableError>) -> Self {
        match error {
            InsertTableError::Registry(error) => error.into(),
            InsertTableError::Table(error) => Self::Tag(error.tag()),
        }
    }
}

impl From<FundingValueError> for Failure {
    fn from(error: FundingValueError) -> Self {
        use FundingValueError::*;
        Self::Tag(match error {
            Coins(e) => e.tag(),
            Registry(e) => return e.into(),
            TextTooLong => TAG_COIN_TOO_LONG,
            BadNumber(tag) => tag,
            OutOfRange(_) => 0xf0,
        })
    }
}

impl From<DeployerFeeError> for Failure {
    fn from(error: DeployerFeeError) -> Self {
        match (error.tag(), error) {
            (Some(tag), _) => Self::Tag(tag),
            (None, DeployerFeeError::Registry(error)) => error.into(),
            (None, error) => Self::Refuse(format!("DEX fees: {error:?}")),
        }
    }
}

impl From<RegistrationError<AppendError<RegistrationFailure>>> for Failure {
    fn from(error: RegistrationError<AppendError<RegistrationFailure>>) -> Self {
        use RegistrationError::*;
        match error {
            Registry(e) => e.into(),
            StalePdi => Self::Tag(0x194),
            Asset(AppendError::Rejected(RegistrationFailure::Admission(e))) => e
                .tag()
                .map(Self::Tag)
                .unwrap_or_else(|| Self::Refuse(format!("DEX admission: {e:?}"))),
            Asset(AppendError::Rejected(RegistrationFailure::Metadata(e))) => {
                Self::Tag(e.tag(|tag| *tag))
            }
            Asset(other) => Self::Refuse(format!("DEX oracle: {other:?}")),
        }
    }
}

// The asset step operates on the clearinghouse inside the market, leaving
// collateral in the same PDI slot.
struct Step<A>(A);

impl<A: RegistrationAssetStep<House>> RegistrationAssetStep<Market> for Step<A> {
    type Error = A::Error;

    fn check(&mut self, selected: &Market, main: &Market) -> Result<[u64; 2], Self::Error> {
        self.0.check(&selected.house, &main.house)
    }

    fn apply(&mut self, selected: &mut Market, checked: [u64; 2]) -> Result<[u64; 2], Self::Error> {
        self.0.apply(&mut selected.house, checked)
    }
}

fn decimal(text: &str) -> Option<[u8; 16]> {
    // 0x43099f0 already tries the exact and binary64 parsers in order.
    let value = HandlerContext::decimal(text).ok()?;
    let flags = u128::from(value.negative) << 31 | u128::from(value.scale) << 16;
    Some((flags | (value.mantissa >> 64) << 32 | value.mantissa << 64).to_le_bytes())
}

// 0x43099f0 and 0x5c44b40. The reader has no other status, but its error
// type is wider.
fn number(text: &str) -> Result<f64, u16> {
    decimal_f64(text).map_err(|error| match error {
        DispatchError::Rejected(tag) => tag,
        _ => 0xb0,
    })
}

fn stamp(time: ExchangeTime) -> [u8; 12] {
    let mut bytes = [0; 12];
    for (out, word) in bytes.chunks_exact_mut(4).zip(time.words()) {
        out.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

impl Deployment {
    fn coin(&self, coin: &str, block: &Block<'_>) -> Result<(Pdi, usize), u16> {
        self.find_coin(coin, block.perps)
    }

    fn find_coin(&self, coin: &str, perps: &PerpLedger) -> Result<(Pdi, usize), u16> {
        if coin.len() > 100 {
            return Err(TAG_COIN_TOO_LONG);
        }
        let prefix = registry::dex_name_from_symbol(coin);
        let pdi = self.registry.pdi_by_name(prefix).ok_or(TAG_UNKNOWN_DEX)?;
        let index = if pdi.is_main() {
            perps.markets.iter().position(|m| m.name == coin)
        } else {
            self.registry
                .get(pdi)
                .expect("index from registry")
                .clearinghouse
                .house
                .metadata
                .assets
                .records
                .iter()
                .position(|r| r.name == coin.as_bytes())
        };
        Ok((pdi, index.ok_or(TAG_UNKNOWN_COIN)?))
    }

    // 0x2c66fe0 (caps), 0x2c672c0 (margin modes), 0x2c66730 (funding),
    // 0x2c66a20 (table IDs) and 0x2c66d00 (deployer fees) call 0x2c66560 on
    // each map key before the class check. A missing coin fails even if the
    // caller lacks permission.
    fn keyed_pdi<V>(&self, map: &BTreeMap<String, V>, block: &Block<'_>) -> Result<Pdi, u16> {
        if map.len() > 10_000 {
            return Err(0x158);
        }
        let mut selected = None;
        for coin in map.keys() {
            let (pdi, _) = self.coin(coin, block)?;
            if selected.is_some_and(|prior| prior != pdi) {
                return Err(0xf8);
            }
            selected = Some(pdi);
        }
        selected.ok_or(0xf8)
    }

    // 0x2947ff0 emits a single Explicit key for these arms. The stored row
    // takes precedence over the proposed schema, even on a duplicate. A
    // newly assigned account class survives a later adapter rejection.
    fn admit(&mut self, block: &Block<'_>, action: &Request) -> Result<(), u16> {
        let user = block.effective_user;
        let existing = |name: &str| {
            if name.len() > 100 {
                return Err(TAG_COIN_TOO_LONG);
            }
            self.registry.pdi_by_name(name).ok_or(TAG_UNKNOWN_DEX)
        };
        let flag = |pdi| {
            matches!(
                &self
                    .registry
                    .get(pdi)
                    .expect("index from registry")
                    .metadata,
                DexMetadata::Hip3 { ss: Some(_), .. }
            )
        };
        let mut new_star = None;
        let star = match action {
            Request::Register { dex, schema, .. } => match existing(dex) {
                Err(TAG_UNKNOWN_DEX) => schema.as_ref().ok_or(TAG_UNKNOWN_DEX)?.star,
                other => flag(other?),
            },
            Request::Halt { coin, .. } | Request::Annotate { coin, .. } => flag(self.coin(coin, block)?.0),
            Request::OpenInterestCaps(caps) => flag(self.keyed_pdi(caps, block)?),
            Request::MarginModes(modes) => flag(self.keyed_pdi(modes, block)?),
            Request::MarginTableIds(ids) => flag(self.keyed_pdi(ids, block)?),
            Request::Funding(_, texts) => flag(self.keyed_pdi(texts, block)?),
            Request::DeployerFees(fees) => flag(self.keyed_pdi(fees, block)?),
            Request::Migrate(name, _, schema) => {
                new_star = Some(AdmissionKey::Explicit(schema.star));
                flag(existing(name)?)
            }
            Request::Disable(name)
            | Request::InsertTable(name, _)
            | Request::SetOracle(name, _)
            | Request::FeeRecipient(name, _)
            | Request::Delegate(name, _) => flag(existing(name)?),
        };
        let mut trading = TradingState::default();
        std::mem::swap(&mut trading.users, &mut self.inputs.deployment_classes);
        let selection: Selection =
            [AdmissionKey::Explicit(star)].into_iter().chain(new_star).collect();
        let checked = trading.check(user, selection, false);
        self.inputs.deployment_classes = trading.users;
        checked
    }

    pub(crate) fn register_token(
        &mut self,
        action: spot_token_deployment::Request,
        signer: Address,
        block: &Block<'_>,
        spot: &mut SpotClearinghouse,
        ids: &mut crate::spot_send::TokenIds,
    ) -> Result<Result<(), u16>, String> {
        spot_token_deployment::apply(
            action,
            signer,
            block,
            spot,
            self.spot_market.as_mut(),
            self.spot_tokens.as_mut(),
            ids,
            self.inputs.class(signer),
        )
    }

    pub(crate) fn apply_token(
        &mut self,
        action: spot_token_actions::Request,
        signer: Address,
        block: &Block<'_>,
        accounts: spot_token_actions::Accounts<'_>,
    ) -> Result<Result<Option<Cancels>, u16>, String> {
        let (registry, inputs) = (&self.registry, &self.inputs);
        let used = |name: &str| {
            registry.pdi_by_name(name).is_some() || inputs.names_68.contains(name) || inputs.names_38.contains(name)
        };
        let unowned_labels = !inputs.names_38.is_empty();
        let accounts = (accounts, spot_token_actions::Names { used: &used, unowned_labels });
        let (market, tokens) = (self.spot_market.as_mut(), self.spot_tokens.as_mut());
        spot_token_actions::apply(action, signer, block, accounts, market, tokens, self.inputs.class(signer))
    }

    pub(crate) fn apply_spot(
        &mut self,
        action: spot_deployment::Request,
        signer: Address,
        block: &Block<'_>,
        spot: &mut SpotClearinghouse,
        quotes: Option<&mut QuoteTokenState>,
        books: (&mut node115_orderbook::Books<u32>, bool),
    ) -> Result<Result<Vec<usize>, u16>, String> {
        // Both further checks run over an empty selection for spotDeploy.
        spot_deployment::apply(
            action,
            signer,
            block.chain,
            block.now,
            spot,
            block.validators,
            self.spot_market.as_mut(),
            quotes,
            books,
            self.inputs.class(signer),
            |additional, tokens| {
                Ok(block.stake(&self.inputs, &self.registry, signer, additional, tokens))
            },
        )
    }

    pub(crate) fn apply(
        &mut self,
        request: Request,
        signer: Address,
        block: &Block<'_>,
        spot: &mut SpotClearinghouse,
        quotes: Option<&QuoteTokenState>,
    ) -> Result<Result<(), u16>, String> {
        if let Err(tag) = self.admit(block, &request) {
            return Ok(Err(tag));
        }
        let (class, flag8, flag9) = self.inputs.class(signer);
        if !registry::deploy_account_gate_allows(class, flag8.into(), flag9.into()) {
            return Ok(Err(registry::DEPLOY_ACCOUNT_GATE_STATUS));
        }
        let result = match request {
            Request::Register {
                ref dex,
                max_gas,
                ref record,
                ref price,
                ref schema,
            } => self.register(
                signer,
                block,
                spot,
                quotes,
                dex,
                max_gas,
                record,
                price,
                schema.as_ref(),
            ),
            Request::Halt { coin, halted } => self.halt(signer, block, spot, quotes, &coin, halted),
            Request::Disable(name) => self.disable(signer, &name),
            Request::FeeRecipient(name, recipient) => {
                self.set_fee_recipient(signer, block, spot, &name, recipient)
            }
            Request::OpenInterestCaps(caps) => self.set_caps(signer, block, &caps),
            Request::MarginModes(modes) => self.set_margin_modes(signer, block, &modes),
            Request::MarginTableIds(ids) => self.set_margin_table_ids(signer, block, &ids),
            Request::InsertTable(name, table) => self
                .registry
                .insert_margin_table(&signer, &name, |market| {
                    let word = market.collateral;
                    margin_tables::insert(&mut market.house.metadata.tables, table, word)
                })
                .map_err(Failure::from),
            Request::SetOracle(name, submitted) => {
                self.set_oracle(signer, block, &name, &submitted)
            }
            Request::Migrate(name, new_name, schema) => {
                self.migrate(signer, block, spot, quotes, &name, &new_name, &schema)
            }
            Request::Funding(setting, texts) => self.set_funding(signer, block, setting, &texts),
            Request::DeployerFees(fees) => self.set_deployer_fees(signer, block, &fees),
            Request::Annotate {
                coin,
                category,
                description,
                display_name,
                keywords,
            } => {
                let action = PerpAnnotation {
                    coin: &coin,
                    category: &category,
                    description: &description,
                    display_name: display_name.as_deref(),
                    keywords: keywords.iter().map(String::as_str).collect(),
                };
                self.annotate(signer, block, &action)
            }
            Request::Delegate(name, changes) => self
                .registry
                .set_sub_deployers(&signer, &name, &changes)
                .map_err(|e| Failure::Tag(e.tag())),
        };
        match result {
            Ok(()) => Ok(Ok(())),
            Err(Failure::Tag(tag)) => Ok(Err(tag)),
            Err(Failure::Refuse(reason)) => Err(reason),
        }
    }

    // 0x2c59480 runs on the schema owner, even when the payer is a delegate.
    fn require_stake(
        &self,
        owner: Address,
        additional: Option<StakeRequirement>,
        block: &Block<'_>,
        spot: &SpotClearinghouse,
        quotes: Option<&QuoteTokenState>,
    ) -> Result<(), Failure> {
        if owner == [0; 20] {
            return Ok(());
        }
        if additional.is_some()
            && let Some(StakeCheckOutcome::Rejected { tag, .. }) =
                pre_deploy_refusal(block.linked(&owner), block.values(owner))
        {
            return Err(Failure::Tag(tag));
        }
        let market = self
            .spot_market
            .as_ref()
            .ok_or_else(|| Failure::Refuse("unknown deployment spot pairs".into()))?;
        let quotes = quotes.ok_or_else(|| Failure::Refuse("unknown quote token status".into()))?;
        let entries = market
            .stake_entries(owner, block.chain, spot, block.validators, quotes)
            .map_err(Failure::Refuse)?;
        let tag = block.stake(&self.inputs, &self.registry, owner, additional, &entries);
        if tag != TAG_OK {
            return Err(Failure::Tag(tag));
        }
        Ok(())
    }

    fn charge(
        &self,
        registration: &AssetRegistration,
        max_gas: Option<u64>,
        now: ExchangeTime,
        spot: &SpotClearinghouse,
    ) -> Result<Option<RegistrationCharge>, Failure> {
        let present = u64::from(max_gas.is_some());
        let amount = max_gas.unwrap_or_default();
        let tag = self.inputs.auction.map_or(2, |a| a.context.tag);
        registration.check_helper_prefix(present, amount, tag)?;
        let AssetRegistrationRoute::Existing(pdi) = registration.route else {
            return Ok(None);
        };
        let slot = self.registry.get(pdi)?;
        let count = slot.asset_entries.len() as u64;
        let fee =
            registration.existing_registration_fee(&slot.metadata, count, present, amount, tag)?;
        let RegistrationFee::Charge { reserve, .. } = fee else {
            return Ok(None);
        };
        let auction = self
            .inputs
            .auction
            .ok_or(RegistryError::RegistrationContextAbsent)?;
        let token = auction.context.token as usize;
        let price = if let Some((fixed, _)) = fee.fixed_charge(auction.context)? {
            fixed
        } else {
            // 0x3be5790 is also the quote used by the gossip slot auction.
            let slot = Slot {
                bucket_millis: auction.bucket_millis,
                bucket_id: auction.bucket_id,
                start_price: auction.start_price,
                floor: auction.floor,
                token,
                ..Slot::default()
            };
            slot.quote(moment(now.unix_millis()))
                .map_err(|error| match error {
                    DispatchError::Rejected(tag) => Failure::Tag(tag),
                    other => Failure::Refuse(format!("DEX auction: {other:?}")),
                })?
        };
        if !reserve && max_gas.is_some_and(|limit| price > limit) {
            return Err(Failure::Tag(0x18e));
        }
        let balance = spot
            .user_states
            .get(&registration.caller)
            .and_then(|row| row.get(&token));
        if !registry::registration_charge_affordable(balance.map(|b| (b.total, b.hold)), price) {
            return Err(RegistryError::RegistrationChargeUnaffordable.into());
        }
        Ok(Some(RegistrationCharge {
            price,
            token,
            reserve,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn register(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        spot: &mut SpotClearinghouse,
        quotes: Option<&QuoteTokenState>,
        name: &str,
        max_gas: Option<u64>,
        record: &AssetRecord,
        price: &str,
        schema: Option<&Schema>,
    ) -> Result<(), Failure> {
        let word = if schema.is_some() { 0 } else { 1 << 63 };
        let registration = self
            .registry
            .route_asset_registration(name, word, &signer)?;
        let charge = self.charge(&registration, max_gas, block.now, spot)?;
        let (class, flag8, flag9) = self.inputs.class(signer);
        self.registry
            .check_creation_deployer(&registration, flag8.into(), flag9.into(), |_| class)?;
        let additional = schema.map(|_| StakeRequirement::Hip3PerpDex);
        self.require_stake(registration.deployer, additional, block, spot, quotes)?;

        let kind = network(block.chain) as u8;
        let limits = self.inputs.limits;
        let count = self.registry.len();
        let supported: Vec<_> = if schema.is_some() {
            let quotes =
                quotes.ok_or_else(|| Failure::Refuse("unknown quote token status".into()))?;
            enabled(quotes)
        } else {
            Vec::new()
        };
        let names_68: Vec<_> = self.inputs.names_68.iter().map(String::as_str).collect();
        let labels = self.spot_market.iter().filter_map(|market| market.records.as_ref());
        let labels = labels.flat_map(|records| records.deployer_labels.values());
        let names_38: Vec<_> = self.inputs.names_38.iter().chain(labels).map(String::as_str).collect();
        let creation = schema.map(|s| CreationInputs {
            perp_count: count,
            full_name: &s.full_name,
            collateral: s.collateral,
            asset_count: spot.tokens.len() as u64,
            flag_4d: u8::from(s.star),
            exchange_b9a: kind,
            supported_collateral: &supported,
        });

        // The optional Star lookup reads the current Main record order.
        let star = match registration.route {
            AssetRegistrationRoute::PrepareNew => schema.is_some_and(|s| s.star),
            AssetRegistrationRoute::Existing(pdi) => self
                .registry
                .get(pdi)?
                .clearinghouse
                .house
                .overrides
                .is_some(),
        };
        if star {
            let main = &mut self.registry.get_mut(Pdi::MAIN)?.clearinghouse.house;
            index_main(main, block.perps);
        }
        let construct = |pdi, collateral, _: &dex_registry::schema::Hip3Schema| {
            let input = creation.expect("route requires a schema");
            (pdi, new_pair(collateral, new_house(input), limits, new_state(block.now), star))
        };
        let asset = admission::AssetRequest {
            rules: Admission {
                prefix: name,
                kind,
                require_flag: self.inputs.require_isolated,
            },
            record,
            value: price,
            stamp: stamp(block.now),
        };
        let mut step = Step(asset.indexed_step(decimal, |_| None));
        let pdi = self.registry.register_after_stake(
            &registration,
            name,
            || {
                (
                    creation.expect("route requires a schema"),
                    CreationNames {
                        rows_68: &names_68,
                        rows_38: &names_38,
                    },
                    schema.and_then(|s| s.updater),
                )
            },
            construct,
            &mut step,
        )?;

        // 0x2c47148 is after both pushes. A transfer rejection is an action
        // result, so unlike a refused block it preserves the committed pair.
        if let Some(charge) = charge {
            let context = self
                .inputs
                .auction
                .as_mut()
                .map(|auction| &mut auction.context);
            pay_registration_fee(spot, signer, charge, context).map_err(Failure::Tag)?;
            registry::note_reserve_deployment(
                &mut self.registry.get_mut(pdi)?.metadata,
                charge.reserve,
            );
        }
        Ok(())
    }

    fn disable(&mut self, signer: Address, name: &str) -> Result<(), Failure> {
        if name.len() > 100 {
            return Err(Failure::Tag(TAG_COIN_TOO_LONG));
        }
        let pdi = self
            .registry
            .pdi_by_name(name)
            .ok_or(Failure::Tag(TAG_UNKNOWN_DEX))?;
        self.registry
            .authorize_hip3_action(pdi, Hip3DeployAction::DisableDex, &signer)?;
        let row = self.registry.get(pdi)?;
        if row
            .asset_entries
            .iter()
            .any(|entry| !row.clearinghouse.halted().contains(&entry.word_110))
        {
            return Err(Failure::Tag(0xf0));
        }
        self.registry
            .set_disabled_state(pdi, &signer, DisabledState::UserDisabled, false)?;
        Ok(())
    }

    fn set_fee_recipient(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        spot: &SpotClearinghouse,
        name: &str,
        recipient: Address,
    ) -> Result<(), Failure> {
        let (class, flag8, flag9) = self.inputs.class(recipient);
        let account = FeeRecipientAccount {
            // The HIP-3 markets of this engine have no users of their own.
            has_state: block.main.funding.accounts.contains_key(&recipient)
                || spot.user_states.contains_key(&recipient),
            is_vault: block.vaults.get(&recipient).is_some(),
            class,
            flag_7b8: flag8.into(),
            flag_7b9: flag9.into(),
        };
        self.registry
            .set_fee_recipient(&signer, name, recipient, account)?;
        Ok(())
    }

    fn set_caps(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        caps: &BTreeMap<String, Option<u64>>,
    ) -> Result<(), Failure> {
        let pdi = self.keyed_pdi(caps, block).map_err(Failure::Tag)?;
        self.registry
            .authorize_hip3_action(pdi, Hip3DeployAction::SetOpenInterestCaps, &signer)?;
        // 0x2c490a3 resolves every entry before the map write at
        // 0x2c4912b. A rejected later cap cannot commit a valid prefix.
        let resolved = self
            .registry
            .resolve_open_interest_caps(
                caps.iter().map(|(coin, value)| (coin.as_str(), *value)),
                |market| &market.house.metadata.assets,
                |market, asset| {
                    // These newly created HIP-3 markets have no positions.
                    // 0x4485968 returns zero for a missing OI row, provided
                    // the signed multiplier at oracle lane 1 +0 is nonnegative.
                    let mark = market.house.oracle.get((asset % 10_000) as usize)?[1].values[0];
                    i64::try_from(mark).ok().map(|_| 0)
                },
            )
            .map_err(|error| match error.tag() {
                Some(tag) => Failure::Tag(tag),
                None => Failure::Refuse(format!("DEX open interest: {error:?}")),
            })?;
        let entries: Vec<_> = resolved.into_iter().collect();
        self.registry.apply_open_interest_caps(&entries)?;
        Ok(())
    }

    fn set_margin_modes(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        modes: &BTreeMap<String, u8>,
    ) -> Result<(), Failure> {
        // Main coins must resolve, so that they reach the refusal of Main.
        let main = &mut self.registry.get_mut(Pdi::MAIN)?.clearinghouse.house;
        index_main(main, block.perps);
        let modes: Vec<_> = modes.iter().map(|(coin, &mode)| (coin.as_str(), mode)).collect();
        // +0x42ae also stops the registration of a normal asset.
        let no_cross = self.inputs.require_isolated;
        self.registry
            .set_margin_modes(&signer, &modes, no_cross, |market| &mut market.house.metadata.assets)?;
        Ok(())
    }

    fn set_margin_table_ids(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        ids: &BTreeMap<String, u32>,
    ) -> Result<(), Failure> {
        // Main coins must resolve, so that they reach the refusal of Main.
        let main = &mut self.registry.get_mut(Pdi::MAIN)?.clearinghouse.house;
        index_main(main, block.perps);
        let ids: Vec<_> = ids.iter().map(|(coin, &id)| (coin.as_str(), id)).collect();
        // These markets have no users with positions, whom 0x4477d00 would update.
        self.registry
            .set_margin_table_ids(&signer, &ids, |market| &mut market.house.metadata)?;
        Ok(())
    }

    fn set_funding(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        setting: FundingSetting,
        texts: &BTreeMap<String, String>,
    ) -> Result<(), Failure> {
        // Main coins must resolve, so that they reach the refusal of Main.
        let main = &mut self.registry.get_mut(Pdi::MAIN)?.clearinghouse.house;
        index_main(main, block.perps);
        let texts: Vec<_> = texts
            .iter()
            .map(|(coin, text)| (coin.as_str(), text.as_str()))
            .collect();
        self.registry.set_funding_values(
            &signer,
            setting,
            &texts,
            number,
            |market| &mut market.house.metadata.assets,
            |market| &mut market.funding,
        )?;
        Ok(())
    }

    fn set_deployer_fees(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        fees: &BTreeMap<String, (String, bool)>,
    ) -> Result<(), Failure> {
        // Main coins must resolve, so that they reach the refusal of Main.
        let main = &mut self.registry.get_mut(Pdi::MAIN)?.clearinghouse.house;
        index_main(main, block.perps);
        let changes: Vec<_> = fees
            .iter()
            .map(|(coin, (scale, growth_mode))| DeployerFeeChange {
                coin,
                scale,
                growth_mode: *growth_mode,
            })
            .collect();
        let mainnet = block.chain == ChainName::Mainnet;
        let wait = Duration::from_secs(fee_change_interval_secs(mainnet));
        self.registry.set_deployer_fees(
            &signer,
            &changes,
            block.now.into(),
            |last| block.now < ExchangeTime::from(last).deadline(wait),
            number,
            |market| &mut market.house.metadata.assets,
        )?;
        Ok(())
    }

    fn annotate(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        action: &PerpAnnotation<'_>,
    ) -> Result<(), Failure> {
        let (pdi, index) = self.coin(action.coin, block).map_err(Failure::Tag)?;
        self.registry
            .authorize_hip3_action(pdi, Hip3DeployAction::SetPerpAnnotation, &signer)?;
        let new = Annotation::new(action, block.now).map_err(Failure::Tag)?;
        let row = self.registry.get_mut(pdi)?;
        let asset = row.asset_entries[index].word_110;
        annotation::replace(&mut row.clearinghouse.annotations, asset, new)
            .map_err(|_| Failure::Tag(0xf0))
    }

    fn halt(
        &mut self,
        signer: Address,
        block: &Block<'_>,
        spot: &SpotClearinghouse,
        quotes: Option<&QuoteTokenState>,
        coin: &str,
        halted: bool,
    ) -> Result<(), Failure> {
        let (pdi, index) = self.coin(coin, block).map_err(Failure::Tag)?;
        let owner = self
            .registry
            .authorize_hip3_action(pdi, Hip3DeployAction::HaltTrading, &signer)?
            .deployer;
        let id = self.registry.get(pdi)?.asset_entries[index].word_110;
        if !halted {
            self.require_stake(owner, None, block, spot, quotes)?;
        }
        let row = self.registry.get_mut(pdi)?;
        let DexMetadata::Hip3 { state, .. } = &mut row.metadata else {
            return Err(Failure::Tag(0xf4));
        };
        if halted {
            let seconds = match block.chain {
                ChainName::Sandbox | ChainName::Testnet => 300,
                ChainName::Local | ChainName::Mainnet => 3600,
            };
            let last = ExchangeTime::from(state.last_settlement_time);
            if block.now < last.deadline(Duration::from_secs(seconds)) {
                return Err(Failure::Tag(TAG_RECENT_SETTLEMENT));
            }
            if row.clearinghouse.halted_mut().insert(id) {
                state.last_settlement_time = block.now.into();
            }
        } else {
            row.clearinghouse.halted_mut().remove(&id);
        }
        Ok(())
    }
}
