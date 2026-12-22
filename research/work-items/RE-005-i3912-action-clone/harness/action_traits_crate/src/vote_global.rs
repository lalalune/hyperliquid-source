//! Validator votes on global settings, as `l1/src/action/vote_global.rs` writes them.
//!
//! Variants carry one to three letter names on the wire. They are kept here unchanged:
//! nothing in the serializers says what a letter stands for.
use crate::bytes::Hash;
use crate::outcome::OutcomeDeployOperation;
use crate::types::{Address, DecimalString, Index, L1Map, Text};
use crate::unvalidated::{
    Unvalidated, UnvalidatedCollection, UnvalidatedMap, UnvalidatedString, UnvalidatedVec,
};
use crate::validator::{CSigner, CValidator, CValidatorAction};
use serde::Serialize;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
pub struct User(pub Address);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Broadcaster(pub Address);
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Clone, Debug)]
pub struct AssetWire(pub u32);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct PerpCoin(pub String);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Token(pub u64);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct TokenName(pub String);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct DurationString(pub DecimalString);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct MaxLeverage(pub u8);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct MarginTableId(pub u32);
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Title(pub String);
/// Whole number that the target keeps apart from plain `u64`; what it counts is unknown.
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Clone, Debug)]
pub struct Quantity(pub u64);

type Count = Option<Unvalidated<u64>>;
type Decimal = Unvalidated<DecimalString>;
type Duration = Unvalidated<DurationString>;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum GasAuctionName {
    H,
    R,
    S,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct GasAuctionChangeParams {
    pub d: Option<Unvalidated<u32>>,
    pub s: Option<Unvalidated<u64>>,
    pub i: Option<Unvalidated<u32>>,
    pub m: Unvalidated<u64>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum GasAuctionChange {
    D(GasAuctionChangeParams),
    E,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum Hip3BackstopLiquidatorMode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "x")]
    X,
    #[serde(rename = "d")]
    D,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum ReferenceOracleMode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "a")]
    A,
    #[serde(rename = "d")]
    D,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct UnvalidatedReferenceOracleConfigChange {
    pub m: Option<ReferenceOracleMode>,
    pub n: Count,
    pub r: Option<Decimal>,
    pub k: Option<bool>,
    pub c: Option<bool>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTier {
    pub lower_bound: u64,
    pub max_leverage: MaxLeverage,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable {
    pub description: Text,
    pub margin_tiers: UnvalidatedCollection<Vec<RawMarginTier>>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum Side {
    D,
    U,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAsset {
    pub coin: Text,
    pub sz_decimals: u8,
    pub oracle_px: Text,
    pub margin_table_id: MarginTableId,
    pub margin_mode: MarginMode,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Hip3CrossMarginTradingMode {
    Disabled,
    ReduceOnly,
    Enabled,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum GossipPriorityGasAuctionChange {
    D,
    E { n: NonZeroU64, p: GasAuctionParams },
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum SetGossipPriority {
    G(GossipPriorityGasAuctionChange),
    P { g: u64 },
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct GasAuctionParams {
    pub d: Option<NonZeroU64>,
    pub s: Option<u64>,
    pub i: Option<NonZeroU64>,
    pub m: crate::types::Plain<u64>,
}

#[allow(non_snake_case)]
#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum ValidatorL1VoteAction {
    D(Text),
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

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum Counter {
    #[serde(rename = "b")]
    B,
    #[serde(rename = "c")]
    C { i: u64, a: u64 },
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct OtherMode(pub Mode);

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Window {
    pub n: crate::types::Plain<u64>,
    pub m: NonZeroU64,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct RateCurve {
    pub min_rate: Text,
    pub max_rate: Text,
    pub kink_rate: Text,
    pub kink_utilization: Text,
}

#[allow(non_snake_case)]
#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct BoleAmount {
    pub operation: crate::types::BoleOperation,
    pub token: Index,
    pub amount: Option<DecimalString>,
}

/// Payloads of ten 8-byte and one 1-byte `VoteGlobalAction` variants. #115 clones each of them in its own arm
/// (copy of the field, constant tag), as for a type that is `Clone` but not `Copy`; a plain `u64`, `NonZeroU64` or
/// `u8` payload makes rustc fold the arm into the copy of the whole value (VoteGlobalAction::clone at 0x5b5a120).
/// The names are stand-ins: what the values mean is unknown.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(transparent)]
pub struct ClonedU64(pub u64);
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(transparent)]
pub struct ClonedNonZeroU64(pub NonZeroU64);
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(transparent)]
pub struct ClonedU8(pub u8);

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum VoteGlobalAction {
    #[serde(rename = "a")]
    A_(Title),
    #[serde(rename = "b")]
    B_(ClonedU64),
    #[serde(rename = "c")]
    C_(L1Map<Text, u64>),
    #[serde(rename = "d")]
    D_(Text),
    #[serde(rename = "e")]
    E_(ClonedU64),
    #[serde(rename = "f")]
    F_(Text),
    #[serde(rename = "g")]
    G_(RawMarginTable),
    #[serde(rename = "h")]
    H_(L1Map<Text, u32>),
    #[serde(rename = "j")]
    J_(L1Map<Text, u8>),
    #[serde(rename = "k")]
    K_(bool),
    #[serde(rename = "l")]
    L_(BTreeSet<u32>),
    #[serde(rename = "m")]
    M_(ClonedU64),
    #[serde(rename = "n")]
    N_(L1Map<Text, bool>),
    #[serde(rename = "o")]
    O_(ClonedNonZeroU64),
    #[serde(rename = "p")]
    P_(L1Map<Text, bool>),
    #[serde(rename = "q")]
    Q_(ClonedU64),
    #[serde(rename = "r")]
    R_(L1Map<Hash, bool>),
    #[serde(rename = "s")]
    S_(L1Map<Address, bool>),
    #[serde(rename = "t")]
    T_,
    #[serde(rename = "u")]
    U_(L1Map<Text, Text>),
    #[serde(rename = "v")]
    V_(L1Map<Text, Text>),
    #[serde(rename = "w")]
    W_(L1Map<Text, Text>),
    #[serde(rename = "x")]
    /// #115 calls the slice copy of an 8-byte element directly (0x5b6ced0), as for `UnvalidatedVec`.
    X_(UnvalidatedVec<Index>),
    #[serde(rename = "y")]
    Y_(bool),
    #[serde(rename = "z")]
    Z_(Text),
    A(User, bool),
    B(User, Option<Unvalidated<u32>>),
    C(User, bool),
    D(User, bool),
    E(bool),
    F(GasAuctionName, GasAuctionChange),
    G(ClonedU64),
    H(VaultChange),
    I {
        a: AssetWire,
        i: bool,
    },
    J(RegisterAsset),
    K {
        c: UnvalidatedString,
        n: Count,
        u: User,
    },
    L {
        t: Unvalidated<Token>,
        a: UnvalidatedVec<User>,
        r: UnvalidatedVec<User>,
    },
    M(Broadcaster, bool),
    N {
        /// #115 copies these two fields as one 16-byte block.
        s: Option<u32>,
        j: Option<u32>,
    },
    O {
        a: CValidatorAction,
        c: CValidator,
    },
    P,
    Q(Option<ClonedU64>),
    R {
        o: Unvalidated<u64>,
        d: Decimal,
        m: Decimal,
    },
    S {
        s: CSigner,
    },
    T(Quantity),
    W(Index),
    X(ClonedU64),
    Y(bool),
    Z(CValidator, bool),
    #[serde(rename = "aa")]
    /// #115 folds this arm into the whole-value copy, as for plain `Copy` fields; `NodeIp` does not give that.
    Aa_(std::net::Ipv4Addr, bool),
    #[serde(rename = "bb")]
    Bb_(ClonedNonZeroU64),
    #[serde(rename = "cc")]
    Cc_(ClonedU64),
    #[serde(rename = "dd")]
    Dd_(Unvalidated<PerpCoin>, Count),
    #[serde(rename = "ee")]
    Ee_(bool),
    #[serde(rename = "ff")]
    Ff_(Option<Text>),
    #[serde(rename = "gg")]
    Gg_ {
        i: bool,
        s: Unvalidated<u64>,
    },
    #[serde(rename = "hh")]
    Hh_ {
        /// #115 folds this arm into the whole-value copy; the `Address` newtype does not give that.
        a: [u8; 20],
        e: bool,
    },
    #[serde(rename = "ii")]
    Ii_(bool),
    #[serde(rename = "jj")]
    Jj_(ClonedU8),
    #[serde(rename = "kk")]
    Kk_(Quantity),
    #[serde(rename = "mm")]
    Mm_(Quantity),
    #[serde(rename = "nn")]
    Nn_ {
        t: Unvalidated<Token>,
        a: bool,
    },
    #[serde(rename = "oo")]
    Oo_(bool),
    #[serde(rename = "pp")]
    Pp_(bool),
    #[serde(rename = "qq")]
    Qq_ {
        d: Option<UnvalidatedString>,
        t: Unvalidated<u64>,
        u: Unvalidated<u64>,
    },
    #[serde(rename = "rr")]
    Rr_ {
        d: Option<UnvalidatedString>,
        o: Unvalidated<u64>,
    },
    #[serde(rename = "ss")]
    Ss_ {
        d: Option<UnvalidatedString>,
        o: Unvalidated<u64>,
    },
    #[serde(rename = "tt")]
    Tt_ {
        d: Option<UnvalidatedString>,
        r: Unvalidated<u64>,
    },
    #[serde(rename = "uu")]
    Uu_ {
        d: Option<UnvalidatedString>,
        m: Unvalidated<u64>,
    },
    #[serde(rename = "vv")]
    Vv_(bool),
    #[serde(rename = "ww")]
    Ww_(L1Map<Index, bool>),
    #[serde(rename = "xx")]
    Xx_(L1Map<Index, bool>),
    #[serde(rename = "yy")]
    Yy_ {
        v: u8,
        a: Unvalidated<u64>,
        e: bool,
    },
    #[serde(rename = "zz")]
    Zz_(bool),
    AA(bool),
    BB(SetUsdcEvmContract),
    CC(bool),
    DD(SetBole),
    EE(bool),
    FF,
    HH {
        m: Option<Hip3BackstopLiquidatorMode>,
        h: Option<Duration>,
        s: Option<Decimal>,
        n: Count,
    },
    II {
        scale: Decimal,
    },
    JJ(Hip3CrossMarginTradingMode),
    KK(bool),
    LL(OutcomeDeployOperation),
    OO(Text),
    PP(SetGossipPriority),
    QQ(TokenChange),
    RR(Quantity),
    TT {
        d: UnvalidatedReferenceOracleConfigChange,
        o: UnvalidatedMap<Unvalidated<PerpCoin>, UnvalidatedReferenceOracleConfigChange>,
        s: UnvalidatedMap<Index, UnvalidatedReferenceOracleConfigChange>,
    },
    UU {
        mti: Count,
        mdo: Count,
        mdod: Count,
        mnd: Count,
        mao: Count,
        mnao: Count,
        mnaq: Count,
        den: Option<bool>,
    },
    VV(bool),
    WW(L1Map<Address, bool>),
    XX {
        n: SignatureTrackerName,
        q: Decimal,
        i: Decimal,
    },
    YY(Option<ValidatorL1VoteAction>),
    ZZ(Text),
    #[serde(rename = "aaa")]
    Aaa_ {
        g: Option<Duration>,
        v: Option<Duration>,
    },
    #[serde(rename = "bbb")]
    Bbb_ {
        t: Duration,
    },
    #[serde(rename = "ccc")]
    Ccc_ {
        t: Duration,
    },
    #[serde(rename = "fff")]
    Fff_(Counter),
    #[serde(rename = "ggg")]
    Ggg_(L1Map<Text, Option<Text>>),
    #[serde(rename = "hhh")]
    Hhh_(Option<Text>),
    #[serde(rename = "iii")]
    Iii_(L1Map<PerpCoin, Option<Text>>),
    #[serde(rename = "jjj")]
    Jjj_(bool),
    #[serde(rename = "kkk")]
    Kkk_(Mode),
    #[serde(rename = "lll")]
    Lll_ {
        t: Unvalidated<Token>,
        e: bool,
    },
    #[serde(rename = "mmm")]
    Mmm_(OtherMode),
    #[serde(rename = "nnn")]
    Nnn_(Option<Quantity>),
    #[serde(rename = "ooo")]
    Ooo_(ClonedNonZeroU64),
    #[serde(rename = "ppp")]
    Ppp_(L1Map<PerpCoin, Option<Text>>),
    #[serde(rename = "qqq")]
    Qqq_(Option<Window>),
    #[serde(rename = "rrr")]
    Rrr_(bool),
    #[serde(rename = "sss")]
    Sss_(bool),
    #[serde(rename = "ttt")]
    Ttt_,
}
