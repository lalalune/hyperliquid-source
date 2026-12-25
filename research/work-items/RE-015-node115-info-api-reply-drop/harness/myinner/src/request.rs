//! Request type of the info server. The payloads follow the node's destructor and clone.
use serde::Serialize;

#[derive(Clone, Serialize)]
#[serde(tag = "type")]
pub enum InfoRequest {
    FileSnapshot { request: FileQuery, out_path: String },
    WebData2 { user: [u8; 20] },
    WebData3 { user: [u8; 20] },
    Meta { dex: String },
    SpotMeta,
    OutcomeMeta,
    OutcomeDeployerLimits { dex: String },
    ClearinghouseState { dex: String, user: [u8; 20] },
    SpotClearinghouseState { user: [u8; 20] },
    OpenOrders { dex: String, user: [u8; 20] },
    ExchangeStatus,
    FrontendOpenOrders { dex: String, user: [u8; 20] },
    ActiveAssetData { dex: String, user: [u8; 20] },
    MaxMarketOrderNtls,
    VaultSummaries,
    UserVaultEquities,
    LeadingVaults,
    ExtraAgents,
    SubAccounts { dex: String, user: [u8; 20] },
    SubAccounts2,
    UserFees { user: [u8; 20] },
    UserRateLimit,
    SpotDeployState,
    SpotPairDeployAuctionStatus,
    PerpDeployAuctionStatus,
    Votes,
    Delegations,
    DelegatorSummary,
    MaxBuilderFee,
    UserToMultiSigSigners,
    UserRole { user: [u8; 20] },
    PerpsAtOpenInterestCap { dex: String },
    PerpDexLimits { dex: String },
    ValidatorL1Votes,
    MarginTable { dex: String, id: u64 },
    PerpDexs,
    AllPerpMetas,
    UserDexAbstraction,
    PerpDexStatus { dex: String },
    BoleUserState,
    BoleReserveState,
    AllBoleReserveStates,
    UserAbstraction,
    PerpAnnotation { dex: String },
    PerpCategories,
    PerpConciseAnnotations,
    TokenAnnotation,
    TokenConciseAnnotations,
    SettledOutcome,
    SettledQuestion,
    ApprovedBuilders,
    GossipPriorityAuctionStatus,
    OutcomeTemplates,
    Aqav2InterestHistory,
    UserStarState,
}

/// State read by a file snapshot.
#[derive(Clone, Serialize)]
pub enum FileQuery {
    ReferrerStates,
    L4Snapshots { coin: Option<String>, levels: Option<u32>, users: bool, orders: bool },
}

/// Rate-limit weight of one request.
pub struct Weight {
    pub base: u64,
    pub items: u64,
}

/// Builds the kind, the weight and the name from one row per request, in tag order.
macro_rules! requests {
    ($($name:ident $weight:literal,)*) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum Kind { $($name),* }

        impl From<&InfoRequest> for Kind {
            #[inline]
            fn from(request: &InfoRequest) -> Self {
                match request { $(InfoRequest::$name { .. } => Kind::$name),* }
            }
        }

        impl From<&InfoRequest> for Weight {
            #[inline]
            fn from(request: &InfoRequest) -> Self {
                let base = match request { $(InfoRequest::$name { .. } => $weight),* };
                Weight { base, items: 0 }
            }
        }

        impl InfoRequest {
            pub fn name(&self) -> &'static str {
                match self { $(InfoRequest::$name { .. } => concat!("InfoRequest::", stringify!($name))),* }
            }
        }
    };
}

requests! {
    FileSnapshot 60,
    WebData2 20,
    WebData3 60,
    Meta 20,
    SpotMeta 20,
    OutcomeMeta 20,
    OutcomeDeployerLimits 20,
    ClearinghouseState 2,
    SpotClearinghouseState 2,
    OpenOrders 20,
    ExchangeStatus 2,
    FrontendOpenOrders 20,
    ActiveAssetData 20,
    MaxMarketOrderNtls 20,
    VaultSummaries 20,
    UserVaultEquities 20,
    LeadingVaults 20,
    ExtraAgents 2,
    SubAccounts 20,
    SubAccounts2 20,
    UserFees 20,
    UserRateLimit 20,
    SpotDeployState 20,
    SpotPairDeployAuctionStatus 20,
    PerpDeployAuctionStatus 20,
    Votes 20,
    Delegations 20,
    DelegatorSummary 20,
    MaxBuilderFee 20,
    UserToMultiSigSigners 20,
    UserRole 60,
    PerpsAtOpenInterestCap 20,
    PerpDexLimits 20,
    ValidatorL1Votes 60,
    MarginTable 20,
    PerpDexs 60,
    AllPerpMetas 20,
    UserDexAbstraction 20,
    PerpDexStatus 20,
    BoleUserState 20,
    BoleReserveState 20,
    AllBoleReserveStates 60,
    UserAbstraction 20,
    PerpAnnotation 20,
    PerpCategories 20,
    PerpConciseAnnotations 20,
    TokenAnnotation 20,
    TokenConciseAnnotations 20,
    SettledOutcome 20,
    SettledQuestion 20,
    ApprovedBuilders 20,
    GossipPriorityAuctionStatus 20,
    OutcomeTemplates 60,
    Aqav2InterestHistory 20,
    UserStarState 20,
}

pub fn to_value(request: &InfoRequest) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(duplicate(request))
}

#[inline(never)]
pub fn duplicate(request: &InfoRequest) -> InfoRequest {
    request.clone()
}
