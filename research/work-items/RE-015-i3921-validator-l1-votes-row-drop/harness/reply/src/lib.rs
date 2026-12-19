#![forbid(unsafe_code)]
//! Turns each `/info` reply into an HTTP JSON response.
mod types;
#[path = "../../../../RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
mod l1_map;
#[path = "../../../../RE-001-node115-alt-vote-ordering/src/action.rs"]
#[allow(dead_code, non_camel_case_types, non_snake_case)]
pub mod action;
use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_TYPE};
use http::{HeaderMap, StatusCode};
use serde::Serialize;
use std::hint::black_box;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u16)]
pub enum InfoError {
    SerdeJson(serde_json::Error) = 0xc2,
    Big(u128, [u64; 12]) = 0x100,
}
impl From<serde_json::Error> for InfoError {
    fn from(e: serde_json::Error) -> Self {
        InfoError::SerdeJson(e)
    }
}
pub type Reply = Result<(HeaderMap, Bytes, StatusCode), InfoError>;

#[inline(never)]
fn json<T: Serialize>(value: &T) -> Reply {
    let bytes = serde_json::to_vec(value)?;
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok((headers, Bytes::from(bytes), StatusCode::OK))
}

macro_rules! responses {
    ($($name:ident: $payload:ty,)*) => {
        pub enum InfoResponse { $($name($payload),)* }
        impl InfoResponse {
            #[inline(never)]
            pub fn reply(self) -> Reply {
                match self { $(InfoResponse::$name(value) => json(&value),)* }
            }
        }
    };
}
responses! {
    FileSnapshot: (),
    WebData2: Box<WebData2>,
    WebData3: WebData3,
    Meta: PerpMeta,
    AllPerpMetas: Vec<PerpMeta>,
    SpotMeta: SpotMeta,
    OutcomeMeta: std::sync::Arc<OutcomeMeta>,
    OutcomeDeployerLimits: Plain<2>,
    ClearinghouseState: Clearinghouse,
    SpotClearinghouseState: SpotClearinghouse,
    OpenOrders: Vec<Named<8>>,
    ExchangeStatus: ExchangeStatus,
    FrontendOpenOrders: Vec<OpenOrder>,
    ActiveAssetData: AssetData,
    MaxMarketOrderNtls: Vec<Plain<2>>,
    VaultSummaries: Vec<VaultSummary>,
    UserVaultEquities: Vec<Plain<5>>,
    LeadingVaults: Vec<Named<3>>,
    ExtraAgents: Vec<Agent>,
    SubAccounts: Option<Vec<SubAccount>>,
    SubAccounts2: Option<Vec<SubAccount2>>,
    UserFees: UserFees,
    UserRateLimit: Plain<4>,
    SpotDeployState: SpotDeploy,
    SpotPairDeployAuctionStatus: Option<Auction>,
    PerpDeployAuctionStatus: Option<Auction>,
    Votes: Vec<Plain<6>>,
    Delegations: Vec<Delegation>,
    DelegatorSummary: Stake,
    MaxBuilderFee: Fee,
    UserToMultiSigSigners: Option<Signers>,
    UserRole: Role,
    PerpsAtOpenInterestCap: std::collections::BTreeSet<String>,
    ValidatorL1Votes: Vec<ValidatorL1Vote>,
    MarginTable: MarginTable,
    PerpDexs: Vec<Option<PerpDex>>,
    PerpDexLimits: Option<DexLimits>,
    UserDexAbstraction: Option<bool>,
    PerpDexStatus: PerpDexStatus,
    BoleUserState: BoleUser,
    BoleReserveState: Option<Reserve>,
    AllBoleReserveStates: Entries<Plain<13>>,
    UserAbstraction: Five,
    PerpAnnotation: Option<Annotation>,
    PerpCategories: Pairs<String, String>,
    PerpConciseAnnotations: Entries<Named<9>>,
    TokenAnnotation: Option<Annotation>,
    TokenConciseAnnotations: Entries<Named<7>>,
    SettledOutcome: Option<SettledOutcome>,
    SettledQuestion: Option<Question>,
    ApprovedBuilders: Vec<Address>,
    GossipPriorityAuctionStatus: Option<(Vec<Option<std::net::Ipv4Addr>>, Vec<Plain<7>>)>,
    OutcomeTemplates: Vec<Heavy<7, 0>>,
    Aqav2InterestHistory: Option<Entries<Plain<5>>>,
    UserStarState: Stars,
}
