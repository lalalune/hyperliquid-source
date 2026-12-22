//! Validator votes on global settings, converted from the repository's serializer types.
use crate::outcome::OutcomeDeployOperation;
use crate::perp::{MarginMode, RawMarginTable};
use crate::types::*;
use crate::validator::{CSigner, CValidator, CValidatorAction, NodeIp};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

#[derive(Deserialize)]
pub struct User(pub Address);
#[derive(Deserialize)]
pub struct Broadcaster(pub Address);
#[derive(Deserialize)]
pub struct DurationString(pub DecimalString);
#[derive(Deserialize)]
pub struct Title(pub String);

type Count = Option<Unvalidated<u64>>;
type Decimal = Unvalidated<DecimalString>;
type Duration = Unvalidated<DurationString>;

#[derive(Deserialize)]
pub enum GasAuctionName {
    H,
    R,
    S,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GasAuctionChangeParams {
    pub d: Option<Unvalidated<NonZeroU64>>,
    pub s: Option<Units>,
    pub i: Option<Unvalidated<NonZeroU64>>,
    pub m: Units,
}

#[derive(Deserialize)]
pub enum GasAuctionChange {
    D(GasAuctionChangeParams),
    E,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
pub enum Hip3BackstopLiquidatorMode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "x")]
    X,
    #[serde(rename = "d")]
    D,
}

#[derive(Deserialize)]
pub enum ReferenceOracleMode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "a")]
    A,
    #[serde(rename = "d")]
    D,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnvalidatedReferenceOracleConfigChange {
    pub m: Option<ReferenceOracleMode>,
    pub n: Option<Units>,
    pub r: Option<Decimal>,
    pub k: Option<bool>,
    pub c: Option<bool>,
}

#[derive(Deserialize)]
pub enum Side {
    D,
    U,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteGlobalVaultModification {
    pub v: Address,
    pub n: Option<Text>,
    pub d: Option<Text>,
    pub c: Option<Units>,
    pub l: Option<Units>,
    pub a: Option<bool>,
    pub w: Option<bool>,
    pub p: bool,
    pub s: Option<Side>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAsset {
    pub coin: Str,
    pub sz_decimals: u8,
    pub oracle_px: Str,
    pub margin_table_id: MarginTableId,
    pub margin_mode: MarginMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BridgeChange {
    #[serde(rename = "l")]
    Account { a: Address },
    #[serde(rename = "L")]
    Flag(bool),
    #[serde(rename = "i")]
    Rows(L1Map<Address, u64>),
    #[serde(rename = "d")]
    D,
    #[serde(rename = "b")]
    B,
    #[serde(rename = "o")]
    Other(bool),
}

/// The same variants with sixteen-byte rows (stand-in key and value).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BridgeFlags {
    #[serde(rename = "l")]
    Account { a: Address },
    #[serde(rename = "L")]
    Flag(bool),
    #[serde(rename = "i")]
    Rows(L1Map<Index, bool>),
    #[serde(rename = "d")]
    D,
    #[serde(rename = "b")]
    B,
    #[serde(rename = "o")]
    Other(bool),
}

/// The same variants with 21-byte rows (stand-in key and value).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BridgeAddressFlags {
    #[serde(rename = "l")]
    Account { a: Address },
    #[serde(rename = "L")]
    Flag(bool),
    #[serde(rename = "i")]
    Rows(L1Map<Address, bool>),
    #[serde(rename = "d")]
    D,
    #[serde(rename = "b")]
    B,
    #[serde(rename = "o")]
    Other(bool),
}

/// The same variants with 33-byte rows (stand-in key and value).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BridgeHashFlags {
    #[serde(rename = "l")]
    Account { a: Address },
    #[serde(rename = "L")]
    Flag(bool),
    #[serde(rename = "i")]
    Rows(L1Map<Hash, bool>),
    #[serde(rename = "d")]
    D,
    #[serde(rename = "b")]
    B,
    #[serde(rename = "o")]
    Other(bool),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3CrossMarginTradingMode {
    Disabled,
    ReduceOnly,
    Enabled,
}

#[derive(Deserialize)]
pub enum OnlyD {
    D,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AuctionSettings {
    G(OnlyD),
    P { g: GasUnits },
    E { n: RestartPeriod, p: GasAuctionChangeParams },
}

#[derive(Deserialize)]
pub struct GasAuctionParams {
    pub d: Option<NonZeroU64>,
    pub s: Option<u64>,
    pub i: Option<NonZeroU64>,
    pub m: u64,
}

#[allow(non_snake_case)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPriorityRateDelayParams {
    pub d: Option<DecimalString>,
    pub D: Option<DecimalString>,
    pub r: Option<Decimal>,
    pub w: Option<DecimalString>,
    pub e: Option<bool>,
    pub b: Option<DecimalString>,
    pub m: Option<Units>,
    pub a: Option<bool>,
    pub A: Option<DecimalString>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlignedQuoteToken {
    pub token: Token,
    pub technical_staker: Address,
    pub treasury_staker: Address,
    pub treasury_evm_address: Address,
    pub evm_rebalance_contract: Address,
}

#[derive(Deserialize)]
pub enum DeployerChange {
    D(Str),
    Q(Address, bool),
    C(Str, Address),
    P(Str, bool),
    G(Str, bool),
    O(OutcomeDeployOperation),
    #[serde(rename_all = "camelCase")]
    E {
        token: Token,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: Address,
        evm_rebalance_contract: Address,
    },
}

#[derive(Deserialize)]
pub enum Counter {
    #[serde(rename = "b")]
    B,
    #[serde(rename = "c")]
    C { i: CounterIndex, a: Units },
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmEscrowLimits {
    pub n: EscrowSpot,
    pub m: Unvalidated<NonZeroU64>,
}

#[derive(Deserialize)]
pub struct RawRateCurve {
    pub min_rate: Str,
    pub max_rate: Str,
    pub kink_rate: Str,
    pub kink_utilization: Str,
}

#[allow(non_snake_case)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SetBole {
    #[serde(rename = "e")]
    E(bool),
    #[serde(rename = "r")]
    Reserve {
        t: Token,
        l: Option<DecimalString>,
        y: Option<RawRateCurve>,
        b: Option<Units>,
        s: Option<Units>,
        ub: Option<Units>,
        us: Option<Units>,
        Mp: Option<DecimalString>,
        mp: Option<DecimalString>,
    },
    #[serde(rename = "b")]
    B(Option<Units>),
    #[serde(rename = "btp")]
    Btp {
        t: Token,
        p: Option<DecimalString>,
        P: Option<DecimalString>,
        c: Option<Units>,
    },
    P(bool),
    Ps(bool),
    #[serde(rename = "mu")]
    Mu(bool),
    #[serde(rename = "f")]
    F(Str),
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
        pmdl: Option<Units>,
        pmln: Option<Units>,
        pmbm: Option<NonZeroU64>,
        ubgln: Option<Units>,
        ubglm: Option<NonZeroU64>,
        ubuln: Option<Units>,
        ubulm: Option<NonZeroU64>,
    },
    #[serde(rename = "mbs")]
    Mbs(u64),
    #[serde(rename = "adl")]
    Adl {
        t: Token,
        w: Units,
    },
    #[serde(rename = "ri")]
    Ri {
        t: Token,
        s: bool,
    },
}

#[derive(Deserialize)]
pub struct BoleAmount {
    pub operation: crate::types::BoleOperation,
    pub token: Token,
    pub amount: Option<DecimalString>,
}

#[derive(Deserialize)]
pub enum VoteGlobalAction {
    #[serde(rename = "a")]
    A_(Title),
    #[serde(rename = "b")]
    B_(u64),
    #[serde(rename = "c")]
    C_(L1Map<Str, u64>),
    #[serde(rename = "d")]
    D_(Str),
    #[serde(rename = "e")]
    E_(u64),
    #[serde(rename = "f")]
    F_(Str),
    #[serde(rename = "g")]
    G_(RawMarginTable),
    #[serde(rename = "h")]
    H_(L1Map<Str, u32>),
    #[serde(rename = "j")]
    J_(L1Map<Str, u8>),
    #[serde(rename = "k")]
    K_(bool),
    #[serde(rename = "l")]
    L_(BTreeSet<u32>),
    #[serde(rename = "m")]
    M_(u64),
    #[serde(rename = "n")]
    N_(L1Map<Str, bool>),
    #[serde(rename = "o")]
    O_(NonZeroU64),
    #[serde(rename = "p")]
    P_(L1Map<Str, bool>),
    #[serde(rename = "q")]
    Q_(u64),
    #[serde(rename = "r")]
    R_(L1Map<Hash, bool>),
    #[serde(rename = "s")]
    S_(L1Map<Address, bool>),
    #[serde(rename = "t")]
    T_,
    #[serde(rename = "u")]
    U_(L1Map<Str, Str>),
    #[serde(rename = "v")]
    V_(L1Map<Str, Str>),
    #[serde(rename = "w")]
    W_(L1Map<Str, Str>),
    #[serde(rename = "x")]
    X_(Vec<Token>),
    #[serde(rename = "y")]
    Y_(bool),
    #[serde(rename = "z")]
    Z_(Str),
    A(User, bool),
    B(User, Option<Unvalidated<u32>>),
    C(User, bool),
    D(User, bool),
    E(bool),
    F(GasAuctionName, GasAuctionChange),
    G(u64),
    H(VoteGlobalVaultModification),
    I {
        a: AssetWire,
        i: bool,
    },
    J(RegisterAsset),
    K {
        c: Text,
        n: Count,
        u: User,
    },
    L {
        t: Token,
        a: UnvalidatedVec<User>,
        r: UnvalidatedVec<User>,
    },
    M(Broadcaster, bool),
    N {
        s: Option<Unvalidated<NonZeroU64>>,
        j: Option<Unvalidated<NonZeroU64>>,
    },
    O {
        a: CValidatorAction,
        c: CValidator,
    },
    P,
    Q(Option<u64>),
    R {
        o: Unvalidated<u64>,
        d: Decimal,
        m: Decimal,
    },
    S {
        s: CSigner,
    },
    T(u64),
    W(Token),
    X(u64),
    Y(bool),
    Z(CValidator, bool),
    #[serde(rename = "aa")]
    Aa_(NodeIp, bool),
    #[serde(rename = "bb")]
    Bb_(NonZeroU64),
    #[serde(rename = "cc")]
    Cc_(u64),
    #[serde(rename = "dd")]
    Dd_(Unvalidated<PerpCoin>, Count),
    #[serde(rename = "ee")]
    Ee_(bool),
    #[serde(rename = "ff")]
    Ff_(Option<Str>),
    #[serde(rename = "gg")]
    Gg_ {
        i: bool,
        s: Unvalidated<NonZeroU64>,
    },
    #[serde(rename = "hh")]
    Hh_ {
        a: Address,
        e: bool,
    },
    #[serde(rename = "ii")]
    Ii_(bool),
    #[serde(rename = "jj")]
    Jj_(u8),
    #[serde(rename = "kk")]
    Kk_(u64),
    #[serde(rename = "mm")]
    Mm_(u64),
    #[serde(rename = "nn")]
    Nn_ {
        t: Token,
        a: bool,
    },
    #[serde(rename = "oo")]
    Oo_(bool),
    #[serde(rename = "pp")]
    Pp_(bool),
    #[serde(rename = "qq")]
    Qq_ {
        d: Option<Text>,
        t: Unvalidated<u64>,
        u: Unvalidated<u64>,
    },
    #[serde(rename = "rr")]
    Rr_ {
        d: Option<Text>,
        o: Unvalidated<u64>,
    },
    #[serde(rename = "ss")]
    Ss_ {
        d: Option<Text>,
        o: Unvalidated<u64>,
    },
    #[serde(rename = "tt")]
    Tt_ {
        d: Option<Text>,
        r: Unvalidated<NonZeroU64>,
    },
    #[serde(rename = "uu")]
    Uu_ {
        d: Option<Text>,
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
    BB(BridgeChange),
    BF(BridgeFlags),
    BA(BridgeAddressFlags),
    BH(BridgeHashFlags),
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
    OO(Str),
    PP(AuctionSettings),
    QQ(NewPriorityRateDelayParams),
    RR(u64),
    TT {
        d: UnvalidatedReferenceOracleConfigChange,
        o: UnvalidatedMap<Unvalidated<PerpCoin>, UnvalidatedReferenceOracleConfigChange>,
        s: UnvalidatedMap<Token, UnvalidatedReferenceOracleConfigChange>,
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
    YY(Option<DeployerChange>),
    ZZ(Str),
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
    Ggg_(L1Map<Str, Option<Str>>),
    #[serde(rename = "hhh")]
    Hhh_(Option<Str>),
    #[serde(rename = "iii")]
    Iii_(L1Map<Str, Option<Str>>),
    #[serde(rename = "jjj")]
    Jjj_(bool),
    #[serde(rename = "kkk")]
    Kkk_(Mode),
    #[serde(rename = "lll")]
    Lll_ {
        t: Token,
        e: bool,
    },
    #[serde(rename = "mmm")]
    Mmm_(Mode),
    #[serde(rename = "nnn")]
    Nnn_(Option<u64>),
    #[serde(rename = "ooo")]
    Ooo_(NonZeroU64),
    #[serde(rename = "ppp")]
    Ppp_(L1Map<Str, Option<Str>>),
    #[serde(rename = "qqq")]
    Qqq_(Option<EvmEscrowLimits>),
    #[serde(rename = "rrr")]
    Rrr_(bool),
    #[serde(rename = "sss")]
    Sss_(bool),
    #[serde(rename = "ttt")]
    Ttt_,
}
