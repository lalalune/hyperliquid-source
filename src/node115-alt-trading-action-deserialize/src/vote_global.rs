//! Validator votes on global settings.
//!
//! The wire names have one to three letters. Variants with more than one field have the name in the
//! target's expectation string. No string names the others, which keep their letters.
use crate::outcome::OutcomeDeployOperation;
use crate::types::Hash;
use crate::types::{Address, DecimalString, Index, L1Map, TokenNumber, Units};
use crate::unvalidated::{
    Unvalidated, UnvalidatedCollection, UnvalidatedMap, UnvalidatedString, UnvalidatedVec,
};
use crate::validator::{CSigner, CValidator, CValidatorAction, NodeIp};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::num::{NonZeroU32, NonZeroU64, NonZeroU8};

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub Address);
#[derive(Deserialize)]
pub struct Broadcaster(pub Address);
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct AssetWire(pub u32);
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PerpCoin(pub String);
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Token(pub usize);
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenName(pub String);
#[derive(Deserialize)]
pub struct DurationString(pub DecimalString);
#[derive(Deserialize)]
pub struct MaxLeverage(pub NonZeroU8);
#[derive(Deserialize)]
pub struct MarginTableId(pub RawMarginTableId);
#[derive(Deserialize)]
pub struct RawMarginTableId(pub NonZeroU32);
#[derive(Deserialize)]
pub struct Title(pub String);
/// Whole number that the target keeps apart from plain `u64`; what it counts is unknown.
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct Quantity(pub u64);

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
    pub d: Option<NonZeroU64>,
    pub s: Option<Units>,
    pub i: Option<NonZeroU64>,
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
    pub n: Option<TokenNumber>,
    pub r: Option<Decimal>,
    pub k: Option<bool>,
    pub c: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTier {
    pub lower_bound: u64,
    pub max_leverage: MaxLeverage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable {
    pub description: UnvalidatedString,
    pub margin_tiers: UnvalidatedCollection<Vec<RawMarginTier>>,
}

#[derive(Deserialize)]
pub enum VaultSpotMode {
    D,
    U,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteGlobalVaultModification {
    pub v: Address,
    pub n: Option<DecimalString>,
    pub d: Option<DecimalString>,
    pub c: Option<u64>,
    pub l: Option<u64>,
    pub a: Option<bool>,
    pub w: Option<bool>,
    pub p: bool,
    pub s: Option<VaultSpotMode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest2 {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: UnvalidatedString,
    pub margin_table_id: MarginTableId,
    pub margin_mode: MarginMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SetUsdcEvmContract {
    #[serde(rename = "l")]
    Link { a: Address },
    #[serde(rename = "L")]
    Flag(bool),
    #[serde(rename = "i")]
    Rows(UnvalidatedMap<Address, u64>),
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
#[serde(deny_unknown_fields)]
pub enum GossipPriorityGasAuctionChange {
    D,
    #[serde(rename = "E")]
    EnableAndRestart {
        n: NonZeroU64,
        p: GasAuctionParams,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SetGossipPriority {
    G(GossipPriorityGasAuctionChange),
    #[serde(rename = "P")]
    Params {
        g: u64,
    },
}

#[derive(Deserialize)]
#[serde(rename = "GasAuctionChangeParams", deny_unknown_fields)]
pub struct GasAuctionParams {
    pub d: Option<NonZeroU64>,
    pub s: Option<u64>,
    pub i: Option<NonZeroU64>,
    pub m: crate::types::Plain<u64>,
}

#[allow(non_snake_case)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPriorityRateDelayParams {
    pub d: Option<UnvalidatedString>,
    pub D: Option<UnvalidatedString>,
    pub r: Option<DecimalString>,
    pub w: Option<UnvalidatedString>,
    pub e: Option<bool>,
    pub b: Option<UnvalidatedString>,
    pub m: Option<u64>,
    pub a: Option<bool>,
    pub A: Option<UnvalidatedString>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ValidatorL1VoteAction {
    D(Decimal),
    #[serde(rename = "Q")]
    QuarantineUser(User, bool),
    #[serde(rename = "C")]
    CanonicalTokenDeployer(Unvalidated<TokenName>, User),
    #[serde(rename = "P")]
    DisablePerpDex(UnvalidatedString, bool),
    #[serde(rename = "G")]
    AllowHip3GrowthMode(Unvalidated<PerpCoin>, bool),
    O(OutcomeDeployOperation),
    #[serde(rename_all = "camelCase")]
    #[serde(rename = "E")]
    ModifyAqav2 {
        token: Unvalidated<Token>,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: Address,
        evm_rebalance_contract: Address,
    },
}

#[derive(Deserialize)]
pub enum SetUsdcRouting {
    #[serde(rename = "b")]
    B,
    #[serde(rename = "c")]
    PreferCctp { i: u64, a: u64 },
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
    M(Unvalidated<u64>),
}

/// The target compiles `kkk` and `mmm` separately around one `Mode`.
#[derive(Deserialize)]
pub struct OtherMode(pub Mode);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmEscrowLimits {
    pub n: TokenNumber,
    pub m: NonZeroU64,
}

#[derive(Deserialize)]
pub struct RawRateCurve {
    pub min_rate: UnvalidatedString,
    pub max_rate: UnvalidatedString,
    pub kink_rate: UnvalidatedString,
    pub kink_utilization: UnvalidatedString,
}

#[allow(non_snake_case)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SetBole {
    #[serde(rename = "e")]
    E(bool),
    #[serde(rename = "r")]
    Reserve {
        t: Unvalidated<Token>,
        l: Option<DecimalString>,
        y: Option<RawRateCurve>,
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
    BackstopLiquidatorTokenParams {
        t: Unvalidated<Token>,
        p: Option<DecimalString>,
        P: Option<DecimalString>,
        c: Option<u64>,
    },
    P(bool),
    Ps(bool),
    #[serde(rename = "mu")]
    Mu(bool),
    #[serde(rename = "f")]
    F(UnvalidatedString),
    #[serde(rename = "t")]
    TestnetAction {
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
    RateLimit {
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
        t: Unvalidated<Token>,
        w: u64,
    },
    #[serde(rename = "ri")]
    ResetIndex {
        t: Unvalidated<Token>,
        s: bool,
    },
}

#[derive(Deserialize)]
#[serde(rename = "BoleAction")]
pub struct BoleAmount {
    pub operation: crate::types::BoleOperation,
    pub token: Unvalidated<Token>,
    pub amount: Option<DecimalString>,
}

#[derive(Deserialize)]
pub enum VoteGlobalAction {
    #[serde(rename = "a")]
    A_(Title),
    #[serde(rename = "b")]
    B_(u64),
    #[serde(rename = "c")]
    C_(L1Map<UnvalidatedString, u64>),
    #[serde(rename = "d")]
    D_(UnvalidatedString),
    #[serde(rename = "e")]
    E_(u64),
    #[serde(rename = "f")]
    F_(UnvalidatedString),
    #[serde(rename = "g")]
    G_(RawMarginTable),
    #[serde(rename = "h")]
    H_(L1Map<UnvalidatedString, u32>),
    #[serde(rename = "j")]
    J_(L1Map<UnvalidatedString, u8>),
    #[serde(rename = "k")]
    K_(bool),
    #[serde(rename = "l")]
    L_(BTreeSet<u32>),
    #[serde(rename = "m")]
    M_(u64),
    #[serde(rename = "n")]
    N_(L1Map<UnvalidatedString, bool>),
    #[serde(rename = "o")]
    O_(NonZeroU64),
    #[serde(rename = "p")]
    P_(L1Map<UnvalidatedString, bool>),
    #[serde(rename = "q")]
    Q_(u64),
    #[serde(rename = "r")]
    R_(L1Map<Hash, bool>),
    #[serde(rename = "s")]
    S_(L1Map<Address, bool>),
    #[serde(rename = "t")]
    T_,
    #[serde(rename = "u")]
    U_(L1Map<UnvalidatedString, UnvalidatedString>),
    #[serde(rename = "v")]
    V_(L1Map<UnvalidatedString, UnvalidatedString>),
    #[serde(rename = "w")]
    W_(L1Map<UnvalidatedString, UnvalidatedString>),
    #[serde(rename = "x")]
    X_(Vec<Index>),
    #[serde(rename = "y")]
    Y_(bool),
    #[serde(rename = "z")]
    Z_(UnvalidatedString),
    #[serde(rename = "A")]
    QuarantineUser(User, bool),
    #[serde(rename = "B")]
    CancelUserOrders(User, Option<Unvalidated<u32>>),
    #[serde(rename = "C")]
    UserCanLiquidate(User, bool),
    #[serde(rename = "D")]
    UserIsUnrewarded(User, bool),
    E(bool),
    #[serde(rename = "F")]
    DeployGasAuctionChange(GasAuctionName, GasAuctionChange),
    G(u64),
    H(VoteGlobalVaultModification),
    #[serde(rename = "I")]
    HaltPerpTrading {
        a: AssetWire,
        i: bool,
    },
    J(RegisterAssetRequest2),
    #[serde(rename = "K")]
    ModifyReferrer {
        c: UnvalidatedString,
        n: Count,
        u: User,
    },
    #[serde(rename = "L")]
    ModifyNonCirculatingSupply {
        t: Unvalidated<Token>,
        a: UnvalidatedVec<User>,
        r: UnvalidatedVec<User>,
    },
    #[serde(rename = "M")]
    ModifyBroadcaster(Broadcaster, bool),
    #[serde(rename = "N")]
    ModifyCStakingPeriods {
        s: Option<Unvalidated<u32>>,
        j: Option<Unvalidated<u32>>,
    },
    #[serde(rename = "O")]
    CValidator {
        a: CValidatorAction,
        c: CValidator,
    },
    P,
    Q(Option<u64>),
    #[serde(rename = "R")]
    SetReserveAccumulator {
        o: Unvalidated<u64>,
        d: Decimal,
        m: Decimal,
    },
    #[serde(rename = "S")]
    UnjailSigner {
        s: CSigner,
    },
    T(Quantity),
    W(Index),
    X(u64),
    Y(bool),
    #[serde(rename = "Z")]
    DisableCValidator(CValidator, bool),
    #[serde(rename = "aa")]
    DisableNodeIp(NodeIp, bool),
    #[serde(rename = "bb")]
    Bb_(NonZeroU64),
    #[serde(rename = "cc")]
    Cc_(u64),
    #[serde(rename = "dd")]
    SetMaxOiPerSecond(Unvalidated<PerpCoin>, Count),
    #[serde(rename = "ee")]
    Ee_(bool),
    #[serde(rename = "ff")]
    Ff_(Option<UnvalidatedString>),
    #[serde(rename = "gg")]
    SetEvmBlockDuration {
        i: bool,
        s: Unvalidated<u64>,
    },
    #[serde(rename = "hh")]
    SetEvmPrecompileEnabled {
        a: Address,
        e: bool,
    },
    #[serde(rename = "ii")]
    Ii_(bool),
    #[serde(rename = "jj")]
    Jj_(u8),
    #[serde(rename = "kk")]
    Kk_(Quantity),
    #[serde(rename = "mm")]
    Mm_(Quantity),
    #[serde(rename = "nn")]
    EnableQuoteToken {
        t: Unvalidated<Token>,
        a: bool,
    },
    #[serde(rename = "oo")]
    Oo_(bool),
    #[serde(rename = "pp")]
    Pp_(bool),
    #[serde(rename = "qq")]
    SetPerpDexTransferLimits {
        d: Option<UnvalidatedString>,
        t: Unvalidated<u64>,
        u: Unvalidated<u64>,
    },
    #[serde(rename = "rr")]
    SetPerpDexOpenInterestSzCapPerPerp {
        d: Option<UnvalidatedString>,
        o: Unvalidated<u64>,
    },
    #[serde(rename = "ss")]
    SetPerpDexOpenInterestCap {
        d: Option<UnvalidatedString>,
        o: Unvalidated<u64>,
    },
    #[serde(rename = "tt")]
    SetPerpDexDailyPxRange {
        d: Option<UnvalidatedString>,
        r: Unvalidated<u64>,
    },
    #[serde(rename = "uu")]
    SetPerpDexMaxNUsersWithPositions {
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
    SetCoreWriterActionEnabled {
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
    #[serde(rename = "HH")]
    SetHip3BackstopLiquidatorParams {
        m: Option<Hip3BackstopLiquidatorMode>,
        h: Option<Duration>,
        s: Option<Decimal>,
        n: Count,
    },
    #[serde(rename = "II")]
    SetOutcomeFeeScale {
        scale: Decimal,
    },
    JJ(Hip3CrossMarginTradingMode),
    KK(bool),
    LL(OutcomeDeployOperation),
    OO(UnvalidatedString),
    PP(SetGossipPriority),
    QQ(NewPriorityRateDelayParams),
    RR(Quantity),
    #[serde(rename = "TT")]
    SetReferenceOracleConfig {
        d: UnvalidatedReferenceOracleConfigChange,
        o: UnvalidatedMap<Unvalidated<PerpCoin>, UnvalidatedReferenceOracleConfigChange>,
        s: UnvalidatedMap<Index, UnvalidatedReferenceOracleConfigChange>,
    },
    #[serde(rename = "UU")]
    SetOutcomeConstants {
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
    #[serde(rename = "XX")]
    SetHardPolicy {
        n: SignatureTrackerName,
        q: Decimal,
        i: Decimal,
    },
    YY(Option<ValidatorL1VoteAction>),
    ZZ(UnvalidatedString),
    #[serde(rename = "aaa")]
    ModifyCStakingChangeSignerDelays {
        g: Option<Duration>,
        v: Option<Duration>,
    },
    #[serde(rename = "bbb")]
    SetL1HashAdditionalRequirements {
        t: Duration,
    },
    #[serde(rename = "ccc")]
    SetFinishedDepositVotePruneDuration {
        t: Duration,
    },
    #[serde(rename = "fff")]
    Fff_(SetUsdcRouting),
    #[serde(rename = "ggg")]
    Ggg_(L1Map<UnvalidatedString, Option<UnvalidatedString>>),
    #[serde(rename = "hhh")]
    Hhh_(Option<UnvalidatedString>),
    #[serde(rename = "iii")]
    Iii_(L1Map<PerpCoin, Option<UnvalidatedString>>),
    #[serde(rename = "jjj")]
    Jjj_(bool),
    #[serde(rename = "kkk")]
    Kkk_(Mode),
    #[serde(rename = "lll")]
    SetAqav2InterestEnabled {
        t: Unvalidated<Token>,
        e: bool,
    },
    #[serde(rename = "mmm")]
    Mmm_(OtherMode),
    #[serde(rename = "nnn")]
    Nnn_(Option<Quantity>),
    #[serde(rename = "ooo")]
    Ooo_(NonZeroU64),
    #[serde(rename = "ppp")]
    Ppp_(L1Map<PerpCoin, Option<UnvalidatedString>>),
    #[serde(rename = "qqq")]
    Qqq_(Option<EvmEscrowLimits>),
    #[serde(rename = "rrr")]
    Rrr_(bool),
    #[serde(rename = "sss")]
    Sss_(bool),
    #[serde(rename = "ttt")]
    Ttt_,
}
