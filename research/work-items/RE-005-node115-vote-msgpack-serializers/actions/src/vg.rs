use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::{NonZeroU32, NonZeroU64};
use std::net::Ipv4Addr;
use chrono::NaiveDateTime;
use std::{fs::File, io::BufWriter};
use crate::unit::*;

// vote_global

#[derive(Serialize)]
pub struct User(pub Address);
#[derive(Serialize)]
pub struct Broadcaster(pub Address);
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct AssetWire(pub u32);
#[derive(Serialize)]
pub struct PerpCoin(pub String);
#[derive(Serialize)]
pub struct TokenName(pub String);
#[derive(Serialize)]
pub struct DurationString(pub DecimalString);
#[derive(Serialize)]
pub struct MaxLeverage(pub u8);
#[derive(Serialize)]
pub struct MarginTableId(pub u32);
#[derive(Serialize)]
pub struct Title(pub String);
/// Whole number that the target keeps apart from plain `u64`; what it counts is unknown.
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Quantity(pub u64);

type Count = Option<Unvalidated<u64>>;
type Decimal = Unvalidated<DecimalString>;
type Duration = Unvalidated<DurationString>;

#[derive(Serialize)]
pub enum GasAuctionName {
    H,
    R,
    S,
}

#[derive(Serialize)]
pub struct GasAuctionChangeParams {
    pub d: Option<Unvalidated<u32>>,
    pub s: Option<Unvalidated<u64>>,
    pub i: Option<Unvalidated<u32>>,
    pub m: Unvalidated<u64>,
}

#[derive(Serialize)]
pub enum GasAuctionChange {
    D(GasAuctionChangeParams),
    E,
}

#[derive(Serialize)]
pub enum SignatureTrackerName {
    #[serde(rename = "d")]
    D,
    #[serde(rename = "v")]
    V,
    #[serde(rename = "l")]
    L,
    #[serde(rename = "a")]
    A,
}

#[derive(Serialize)]
pub enum Hip3BackstopLiquidatorMode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "x")]
    X,
    #[serde(rename = "d")]
    D,
}

#[derive(Serialize)]
pub enum ReferenceOracleMode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "a")]
    A,
    #[serde(rename = "d")]
    D,
}

#[derive(Serialize)]
pub struct UnvalidatedReferenceOracleConfigChange {
    pub m: Option<ReferenceOracleMode>,
    pub n: Count,
    pub r: Option<Decimal>,
    pub k: Option<bool>,
    pub c: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTier {
    pub lower_bound: u64,
    pub max_leverage: MaxLeverage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable {
    pub description: Text,
    pub margin_tiers: UnvalidatedCollection<Vec<RawMarginTier>>,
}

#[derive(Serialize)]
pub enum Side {
    D,
    U,
}

#[derive(Serialize)]
pub struct VaultChange {
    pub v: Address,
    pub n: Option<DecimalString>,
    pub d: Option<DecimalString>,
    pub c: Option<u64>,
    pub l: Option<u64>,
    pub a: Option<bool>,
    pub w: Option<bool>,
    pub p: bool,
    pub s: Option<Side>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAsset {
    pub coin: Text,
    pub sz_decimals: u8,
    pub oracle_px: Text,
    pub margin_table_id: MarginTableId,
    pub margin_mode: MarginMode,
}

#[derive(Serialize)]
pub enum SetUsdcEvmContract {
    #[serde(rename = "l")]
    Account { a: Address },
    #[serde(rename = "L")]
    Flag(bool),
    #[serde(rename = "i")]
    Rows(UnvalidatedCollection<L1Map<Address, u64>>),
    #[serde(rename = "d")]
    D,
    #[serde(rename = "b")]
    B,
    #[serde(rename = "o")]
    Other(bool),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3CrossMarginTradingMode {
    Disabled,
    ReduceOnly,
    Enabled,
}

#[derive(Serialize)]
pub enum GossipPriorityGasAuctionChange {
    D,
    E { n: NonZeroU64, p: GasAuctionParams },
}

#[derive(Serialize)]
pub enum SetGossipPriority {
    G(GossipPriorityGasAuctionChange),
    P { g: u64 },
}

#[derive(Serialize)]
pub struct GasAuctionParams {
    pub d: Option<NonZeroU64>,
    pub s: Option<u64>,
    pub i: Option<NonZeroU64>,
    pub m: Plain<u64>,
}

#[allow(non_snake_case)]
#[derive(Serialize)]
pub struct TokenChange {
    pub d: Option<Text>,
    pub D: Option<Text>,
    pub r: Option<DecimalString>,
    pub w: Option<Text>,
    pub e: Option<bool>,
    pub b: Option<Text>,
    pub m: Option<u64>,
    pub a: Option<bool>,
    pub A: Option<Text>,
}

#[cfg(not(feature = "text-in-unit"))]
#[derive(Serialize)]
pub struct L1VoteText(pub String);
#[derive(Serialize)]
pub enum ValidatorL1VoteAction {
    D(L1VoteText),
    Q(User, bool),
    C(Unvalidated<TokenName>, User),
    P(UnvalidatedString, bool),
    G(Unvalidated<PerpCoin>, bool),
    O(OutcomeDeployOperation),
    #[serde(rename_all = "camelCase")]
    E {
        token: Unvalidated<Token>,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: Address,
        evm_rebalance_contract: Address,
    },
}

#[derive(Serialize)]
pub enum Counter {
    #[serde(rename = "b")]
    B,
    #[serde(rename = "c")]
    C { i: u64, a: u64 },
}

#[derive(Serialize)]
pub enum Mode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "n")]
    N,
    #[serde(rename = "t")]
    T,
    #[serde(rename = "m")]
    M(u64),
}

/// The target compiles `kkk` and `mmm` separately around one `Mode` serializer.
#[derive(Serialize)]
pub struct OtherMode(pub Mode);

#[derive(Serialize)]
pub struct Window {
    pub n: Plain<u64>,
    pub m: NonZeroU64,
}

#[derive(Serialize)]
pub struct RateCurve {
    pub min_rate: Text,
    pub max_rate: Text,
    pub kink_rate: Text,
    pub kink_utilization: Text,
}

#[allow(non_snake_case)]
#[derive(Serialize)]
pub enum SetBole {
    #[serde(rename = "e")]
    E(bool),
    #[serde(rename = "r")]
    Reserve {
        t: Index,
        l: Option<DecimalString>,
        y: Option<RateCurve>,
        b: Option<u64>,
        s: Option<u64>,
        ub: Option<u64>,
        us: Option<u64>,
        Mp: Option<DecimalString>,
        mp: Option<DecimalString>,
    },
    #[serde(rename = "b")]
    B(Option<u64>),
    #[serde(rename = "btp")]
    Btp {
        t: Index,
        p: Option<DecimalString>,
        P: Option<DecimalString>,
        c: Option<u64>,
    },
    P(bool),
    Ps(bool),
    #[serde(rename = "mu")]
    Mu(bool),
    #[serde(rename = "f")]
    F(Text),
    #[serde(rename = "t")]
    User {
        u: Address,
        a: BoleAmount,
    },
    #[serde(rename = "dp")]
    Dp(bool),
    #[serde(rename = "du")]
    Du(bool),
    #[serde(rename = "pmv")]
    Pmv(u64),
    #[serde(rename = "pma")]
    Pma(u64),
    #[serde(rename = "pmu")]
    Pmu(u64),
    #[serde(rename = "rl")]
    Limits {
        pmdl: Option<u64>,
        pmln: Option<u64>,
        pmbm: Option<u32>,
        ubgln: Option<u64>,
        ubglm: Option<u32>,
        ubuln: Option<u64>,
        ubulm: Option<u32>,
    },
    #[serde(rename = "mbs")]
    Mbs(u64),
    #[serde(rename = "adl")]
    Adl {
        t: Index,
        w: u64,
    },
    #[serde(rename = "ri")]
    Ri {
        t: Index,
        s: bool,
    },
}

#[derive(Serialize)]
pub struct BoleAmount {
    pub operation: BoleOperation,
    pub token: Index,
    pub amount: Option<DecimalString>,
}

// uv
/// Value from outside that is checked after decoding.
#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);

#[cfg(not(feature = "enum-in-unit"))]
include!("vote_enum.rs");
