//! The body of a `POST /info`, read as node #115 reads it.
//!
//! Which fields a request needs, and what a refused one is answered with, is in
//! `research/work-items/RE-012-i3929-info-request-body`.

use info_api::request::InfoRequestKind;
use node115_nonce_key_decode::decode_key;
use serde::{Deserialize, Deserializer, de::Error as _};

/// An account address as JSON text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User(pub [u8; 20]);

impl<'de> Deserialize<'de> for User {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let text = String::deserialize(input)?;
        // All 28 InfoRequest address fields reach the same fixed-width
        // decoder as the nonce key (0x26fa2a0 -> 0x2eabce0).
        decode_key(text.as_bytes()).map(Self).map_err(|_| D::Error::custom("invalid address"))
    }
}

/// The nested request of `fileSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum FileSnapshotRequest {
    ReferrerStates,
    L4Snapshots {
        include_users: bool,
        include_trigger_orders: bool,
        #[serde(default)]
        coin: Option<String>,
        #[serde(default)]
        include_l4_details: bool,
    },
}

// Keep the public spelling while deriving the #115 Serde diagnostics
// at 0x1fba1de and 0x1fbaa6f from the recorded Rust type name.
pub use FileSnapshotRequest as FileSnapshot;

macro_rules! requests {
    ($($name:ident $({ $($(#[$attribute:meta])* $field:ident: $type:ty),+ $(,)? })?,)+) => {
        /// `NodeInfoRequest` of #115 (`0x273ebc0`), with its 55 types in order.
        #[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
        #[serde(tag = "type", rename_all = "camelCase")]
        pub enum InfoRequest {
            $($name $({ $($(#[$attribute])* $field: $type),+ })?,)+
        }

        impl InfoRequest {
            pub fn kind(&self) -> InfoRequestKind {
                match self {
                    $(Self::$name { .. } => InfoRequestKind::$name,)+
                }
            }
        }
    };
}

requests! {
    FileSnapshot {
        request: FileSnapshot,
        #[serde(rename = "outPath")]
        out_path: String,
        #[serde(rename = "includeHeightInOutput")]
        include_height_in_output: bool,
    },
    WebData2 { user: Option<User> },
    WebData3 { user: User },
    Meta { #[serde(default)] dex: String },
    SpotMeta { #[serde(default, rename = "includeDebugDetails")] include_debug_details: bool },
    OutcomeMeta,
    OutcomeDeployerLimits { venue: String },
    ClearinghouseState { user: User, #[serde(default)] dex: String },
    SpotClearinghouseState {
        user: User,
        #[serde(default, rename = "ignorePortfolioMargin")]
        ignore_portfolio_margin: bool,
    },
    OpenOrders { user: User, #[serde(default)] dex: String },
    ExchangeStatus,
    FrontendOpenOrders { user: User, #[serde(default)] dex: String },
    ActiveAssetData { user: User, coin: String },
    MaxMarketOrderNtls,
    VaultSummaries { leader: Option<User> },
    UserVaultEquities { user: User },
    LeadingVaults { user: User },
    ExtraAgents { user: User },
    SubAccounts { user: User, #[serde(default)] dex: String },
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
    PerpsAtOpenInterestCap { #[serde(default)] dex: String },
    PerpDexLimits { dex: String },
    ValidatorL1Votes,
    MarginTable { #[serde(default)] dex: String, id: u32 },
    PerpDexs,
    AllPerpMetas,
    UserDexAbstraction { user: User },
    PerpDexStatus { dex: String },
    BorrowLendUserState { user: User },
    BorrowLendReserveState { token: u64 },
    AllBorrowLendReserveStates,
    UserAbstraction { user: User },
    PerpAnnotation { coin: String },
    PerpCategories,
    PerpConciseAnnotations,
    TokenAnnotation { token: u64 },
    TokenConciseAnnotations,
    SettledOutcome { outcome: u64, #[serde(default)] only_use_db: bool },
    SettledQuestion { question: u64, #[serde(default)] only_use_db: bool },
    ApprovedBuilders { user: User },
    GossipPriorityAuctionStatus,
    OutcomeTemplates,
    Aqav2InterestHistory { token: u64 },
    UserStarState { user: User },
}

/// Why a body is not read. The reply is the plain text of `text`. That of `/info`
/// (`0x1465260`) has no detail of the error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// JSON, but not a request.
    Data,
    Syntax,
    ContentType,
    /// Longer than the server reads.
    BodyTooLarge,
    /// The same for `/evm`, which has its own text (`0x146b2b0`).
    EvmBodyTooLarge,
    /// `0x146b1b0`.
    EvmBodyNotUtf8(std::str::Utf8Error),
}

impl Rejection {
    /// Status and reason (`0x2f07400`).
    pub fn status(self) -> (u16, &'static str) {
        match self {
            Self::Data => (422, "Unprocessable Entity"),
            Self::Syntax | Self::EvmBodyNotUtf8(_) => (400, "Bad Request"),
            Self::BodyTooLarge | Self::EvmBodyTooLarge => (413, "Payload Too Large"),
            Self::ContentType => (415, "Unsupported Media Type"),
        }
    }

    pub fn text(self) -> String {
        match self {
            Self::Data => "Failed to deserialize the JSON body into the target type",
            Self::Syntax => "Failed to parse the request body as JSON",
            Self::ContentType => "Expected request with `Content-Type: application/json`",
            Self::BodyTooLarge => "Failed to buffer the request body",
            Self::EvmBodyTooLarge => "Failed to buffer the request body: length limit exceeded",
            Self::EvmBodyNotUtf8(error) => {
                return format!("Request body didn't contain valid UTF-8: {error}");
            }
        }
        .to_owned()
    }
}

/// Does this `Content-Type` announce JSON? Parameters are not checked.
fn is_json(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    essence
        .strip_prefix("application/")
        .is_some_and(|subtype| subtype == "json" || subtype.ends_with("+json"))
}

/// Why a body that is too long is not read.
pub fn refuse_long(content_type: Option<&str>) -> Rejection {
    if content_type.is_some_and(is_json) { Rejection::BodyTooLarge } else { Rejection::ContentType }
}

/// The type is checked before the body (`0x2e45a9f`). Text after the JSON value
/// is ignored: #115 does not look at it (`0x2e45d58`).
pub fn read(content_type: Option<&str>, body: &[u8]) -> Result<InfoRequest, Rejection> {
    if !content_type.is_some_and(is_json) {
        return Err(Rejection::ContentType);
    }
    let mut input = serde_json::Deserializer::from_slice(body);
    InfoRequest::deserialize(&mut input).map_err(|error| {
        if error.is_data() { Rejection::Data } else { Rejection::Syntax }
    })
}
