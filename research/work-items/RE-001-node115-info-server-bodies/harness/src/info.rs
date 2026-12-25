//! Requests of the node's info endpoint: the enum of RE-002-node115-vendored-p05-content-rows with plain field types.
use serde::Deserialize;
pub type Text = String;
pub type Coin = String;
#[derive(Deserialize)]
pub struct Address(pub [u8; 20]);
pub type User = Address;
pub type Token = u32;
pub type MarginTableId = u32;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum FileSnapshotRequest {
    ReferrerStates,
    L4Snapshots { include_users: bool, include_trigger_orders: bool, coin: Option<Text>, #[serde(default)] include_l4_details: bool },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum NodeInfoRequest {
    FileSnapshot { request: FileSnapshotRequest, out_path: Text, include_height_in_output: bool },
    WebData2 { user: Option<Address> },
    WebData3 { user: User },
    Meta { #[serde(default)] dex: Text },
    SpotMeta { #[serde(default)] include_debug_details: bool },
    OutcomeMeta,
    OutcomeDeployerLimits { venue: Text },
    ClearinghouseState { user: User, #[serde(default)] dex: Text },
    SpotClearinghouseState { user: User, #[serde(default)] ignore_portfolio_margin: bool },
    OpenOrders { user: User, #[serde(default)] dex: Text },
    ExchangeStatus,
    FrontendOpenOrders { user: User, #[serde(default)] dex: Text },
    ActiveAssetData { user: User, coin: Coin },
    MaxMarketOrderNtls,
    VaultSummaries { leader: Option<Address> },
    UserVaultEquities { user: User },
    LeadingVaults { user: User },
    ExtraAgents { user: User },
    SubAccounts { user: User, #[serde(default)] dex: Text },
    SubAccounts2 { user: User },
    UserFees { user: User },
    UserRateLimit { user: User },
    SpotDeployState { user: User },
    SpotPairDeployAuctionStatus,
    PerpDeployAuctionStatus,
    Votes { user: User },
    Delegations { user: User },
    DelegatorSummary { user: User },
    MaxBuilderFee { user: User, builder: User },
    UserToMultiSigSigners { user: User },
    UserRole { user: User },
    PerpsAtOpenInterestCap { #[serde(default)] dex: Text },
    PerpDexLimits { dex: Text },
    ValidatorL1Votes,
    MarginTable { #[serde(default)] dex: Text, id: MarginTableId },
    PerpDexs,
    AllPerpMetas,
    UserDexAbstraction { user: User },
    PerpDexStatus { dex: Text },
    #[serde(rename = "borrowLendUserState")]
    BoleUserState { user: User },
    #[serde(rename = "borrowLendReserveState")]
    BoleReserveState { token: Token },
    #[serde(rename = "allBorrowLendReserveStates")]
    AllBoleReserveStates,
    UserAbstraction { user: User },
    PerpAnnotation { coin: Coin },
    PerpCategories,
    PerpConciseAnnotations,
    TokenAnnotation { token: Token },
    TokenConciseAnnotations,
    SettledOutcome { outcome: Token, #[serde(default, rename = "only_use_db")] only_use_db: bool },
    SettledQuestion { question: Token, #[serde(default, rename = "only_use_db")] only_use_db: bool },
    ApprovedBuilders { user: User },
    GossipPriorityAuctionStatus,
    OutcomeTemplates,
    Aqav2InterestHistory { token: Token },
    UserStarState { user: User },
}
