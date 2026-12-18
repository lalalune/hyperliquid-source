// MIT. Owned form of the logical node115-info-request-value request model.
#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use serde::Serialize;

#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let mut hex = String::with_capacity(42);
        hex.push_str("0x");
        for b in self.0 {
            write!(&mut hex, "{b:02x}").unwrap();
        }
        serializer.serialize_str(&hex)
    }
}
#[derive(Clone, Serialize)]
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
        #[serde(skip_serializing_if = "Option::is_none")]
        coin: Option<String>,
        #[serde(skip_serializing_if = "is_default")]
        include_l4_details: bool,
    },
}
#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum InfoRequest {
    FileSnapshot {
        request: FileSnapshotRequest,
        out_path: Text,
        include_height_in_output: bool,
    },
    WebData2 {
        user: Option<Address>,
    },
    WebData3 {
        user: Address,
    },
    Meta {
        dex: Text,
    },
    SpotMeta {
        #[serde(skip_serializing_if = "is_default")]
        include_debug_details: bool,
    },
    OutcomeMeta,
    OutcomeDeployerLimits {
        venue: Text,
    },
    ClearinghouseState {
        user: Address,
        dex: Text,
    },
    SpotClearinghouseState {
        user: Address,
        ignore_portfolio_margin: bool,
    },
    OpenOrders {
        user: Address,
        dex: Text,
    },
    ExchangeStatus,
    FrontendOpenOrders {
        user: Address,
        dex: Text,
    },
    ActiveAssetData {
        user: Address,
        coin: Text,
    },
    MaxMarketOrderNtls,
    VaultSummaries {
        leader: Option<Address>,
    },
    UserVaultEquities {
        user: Address,
    },
    LeadingVaults {
        user: Address,
    },
    ExtraAgents {
        user: Address,
    },
    SubAccounts {
        user: Address,
        dex: Text,
    },
    SubAccounts2 {
        user: Address,
    },
    UserFees {
        user: Address,
    },
    UserRateLimit {
        user: Address,
    },
    SpotDeployState {
        user: Address,
    },
    SpotPairDeployAuctionStatus,
    PerpDeployAuctionStatus,
    Votes {
        user: Address,
    },
    Delegations {
        user: Address,
    },
    DelegatorSummary {
        user: Address,
    },
    MaxBuilderFee {
        user: Address,
        builder: Address,
    },
    UserToMultiSigSigners {
        user: Address,
    },
    UserRole {
        user: Address,
    },
    PerpsAtOpenInterestCap {
        dex: Text,
    },
    PerpDexLimits {
        dex: Text,
    },
    ValidatorL1Votes,
    MarginTable {
        dex: Text,
        id: u32,
    },
    PerpDexs,
    AllPerpMetas,
    UserDexAbstraction {
        user: Address,
    },
    PerpDexStatus {
        dex: Text,
    },
    BorrowLendUserState {
        user: Address,
    },
    BorrowLendReserveState {
        token: u64,
    },
    AllBorrowLendReserveStates,
    UserAbstraction {
        user: Address,
    },
    PerpAnnotation {
        coin: Text,
    },
    PerpCategories,
    PerpConciseAnnotations,
    TokenAnnotation {
        token: u64,
    },
    TokenConciseAnnotations,
    SettledOutcome {
        outcome: usize,
        #[serde(rename = "only_use_db", skip_serializing_if = "is_default")]
        only_use_db: bool,
    },
    SettledQuestion {
        question: usize,
        #[serde(rename = "only_use_db", skip_serializing_if = "is_default")]
        only_use_db: bool,
    },
    ApprovedBuilders {
        user: Address,
    },
    GossipPriorityAuctionStatus,
    OutcomeTemplates,
    Aqav2InterestHistory {
        token: u64,
    },
    UserStarState {
        user: Address,
    },
}
#[unsafe(no_mangle)]
pub fn duplicate(x: &InfoRequest) -> InfoRequest {
    x.clone()
}

#[derive(Clone, Serialize)]
pub struct Text(pub String);

#[unsafe(no_mangle)]
pub fn encode(x: &InfoRequest) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(x)
}
fn is_default<T: Default + PartialEq>(b: &T) -> bool {
    *b == T::default()
}
