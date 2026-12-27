//! Requests of the node's info endpoint. Field names follow `src/node115-info-request-value`.
use crate::types::*;
use crate::vote::{DurationString as Coin, User};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum FileSnapshotRequest {
    ReferrerStates,
    L4Snapshots {
        include_users: bool,
        include_trigger_orders: bool,
        coin: Option<Text>,
        #[serde(default)]
        include_l4_details: bool,
    },
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum NodeInfoRequest {
    FileSnapshot {
        request: FileSnapshotRequest,
        out_path: Text,
        include_height_in_output: bool,
    },
    WebData2 {
        user: Option<Address>,
    },
    WebData3 {
        user: User,
    },
    Meta {
        #[serde(default)]
        dex: Text,
    },
    SpotMeta {
        #[serde(default)]
        include_debug_details: bool,
    },
    OutcomeMeta,
    OutcomeDeployerLimits {
        venue: Text,
    },
    ClearinghouseState {
        user: User,
        #[serde(default)]
        dex: Text,
    },
    SpotClearinghouseState {
        user: User,
        #[serde(default)]
        ignore_portfolio_margin: bool,
    },
    OpenOrders {
        user: User,
        #[serde(default)]
        dex: Text,
    },
    ExchangeStatus,
    FrontendOpenOrders {
        user: User,
        #[serde(default)]
        dex: Text,
    },
    ActiveAssetData {
        user: User,
        coin: Coin,
    },
    MaxMarketOrderNtls,
    VaultSummaries {
        leader: Option<Address>,
    },
    UserVaultEquities {
        user: User,
    },
    LeadingVaults {
        user: User,
    },
    ExtraAgents {
        user: User,
    },
    SubAccounts {
        user: User,
        #[serde(default)]
        dex: Text,
    },
    SubAccounts2 {
        user: User,
    },
    UserFees {
        user: User,
    },
    UserRateLimit {
        user: User,
    },
    SpotDeployState {
        user: User,
    },
    SpotPairDeployAuctionStatus,
    PerpDeployAuctionStatus,
    Votes {
        user: User,
    },
    Delegations {
        user: User,
    },
    DelegatorSummary {
        user: User,
    },
    MaxBuilderFee {
        user: User,
        builder: User,
    },
    UserToMultiSigSigners {
        user: User,
    },
    UserRole {
        user: User,
    },
    PerpsAtOpenInterestCap {
        #[serde(default)]
        dex: Text,
    },
    PerpDexLimits {
        dex: Text,
    },
    ValidatorL1Votes,
    MarginTable {
        #[serde(default)]
        dex: Text,
        id: MarginTableId,
    },
    PerpDexs,
    AllPerpMetas,
    UserDexAbstraction {
        user: User,
    },
    PerpDexStatus {
        dex: Text,
    },
    #[serde(rename = "borrowLendUserState")]
    BoleUserState {
        user: User,
    },
    #[serde(rename = "borrowLendReserveState")]
    BoleReserveState {
        token: Token,
    },
    AllBorrowLendReserveStates,
    UserAbstraction {
        user: User,
    },
    PerpAnnotation {
        coin: Coin,
    },
    PerpCategories,
    PerpConciseAnnotations,
    TokenAnnotation {
        token: Token,
    },
    TokenConciseAnnotations,
    SettledOutcome {
        outcome: Token,
        #[serde(default, rename = "only_use_db")]
        only_use_db: bool,
    },
    SettledQuestion {
        question: Token,
        #[serde(default, rename = "only_use_db")]
        only_use_db: bool,
    },
    ApprovedBuilders {
        user: User,
    },
    GossipPriorityAuctionStatus,
    OutcomeTemplates,
    Aqav2InterestHistory {
        token: Token,
    },
    UserStarState {
        user: User,
    },
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum VaultRelationship {
    Normal,
    Parent { child_addresses: BTreeSet<Address> },
    Child { parent_address: Address },
}

pub fn json(s: &str) -> bool {
    std::hint::black_box(serde_json::from_str::<NodeInfoRequest>(s)).is_ok()
        | std::hint::black_box(serde_json::from_str::<VaultRelationship>(s)).is_ok()
}

/// Same record as a payload of the action enum, so that the buffered decoders exist for both formats.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultChange {
    pub relationship: VaultRelationship,
}
