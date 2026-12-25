//! Action keys of the global and validator vote maps.
//!
//! Order matters for the sorted map writer. The outer discriminants follow
//! #115's name lists at 0x6491fa8 and 0x6492b88. Wire letters are kept where
//! the data does not establish a more descriptive name. No action is applied.
use super::*;

// Bare strings denote unit variants. Payload variants are always one-entry
// maps, even if the payload is itself a nil or a named record.
macro_rules! choices {
    ($name:ident { $($case:ident $(($value:ty))? = $wire:literal),+ $(,)? }) => {
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
        pub enum $name {
            $($case $(($value))?,)+
        }

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                let payload = c.bytes.get(c.at) == Some(&0x81);
                if payload {
                    c.at += 1;
                }
                match (text(c)?, payload) {
                    $(($wire, choices!(@payload $($value)?)) =>
                        Ok(Self::$case $((<$value>::read(c, None)?))?),)+
                    _ => Err(GuardError::UnknownVariant),
                }
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                match self {
                    $(Self::$case $((choices!(@bind $value, x)))? =>
                        choices!(@emit w, $wire $(, $value, x)?),)+
                }
            }
        }
    };
    (@payload) => { false };
    (@payload $value:ty) => { true };
    (@bind $value:ty, $x:ident) => { $x };
    (@emit $w:ident, $wire:literal) => { $w.text($wire) };
    (@emit $w:ident, $wire:literal, $value:ty, $x:ident) => { $w.record([($wire, $x)]) };
}

// Unlike the top-level trackers these records are comparable map keys.
// Their named and comparison orders agree on the tested inputs.
macro_rules! fields {
    ($name:ident { $($member:ident: $value:ty = $wire:literal),+ $(,)? }) => {
        named_record!(#[derive(Ord, PartialOrd)] $name {
            $($member: $value = $wire,)+
        });
    };
}

mod outcomes;
pub use outcomes::*;

choices!(ValidatorAction {
    D(String) = "D",
    QuarantineUser((User, bool)) = "Q",
    CanonicalTokenDeployer((String, User)) = "C",
    DisablePerpDex((String, bool)) = "P",
    AllowHip3GrowthMode((String, bool)) = "G",
    Outcome(Outcome) = "O",
    ModifyAqav2(ModifyAqav2) = "E",
});

fields!(ModifyAqav2 {
    token: u64 = "token",
    technical_staker: User = "technicalStaker",
    treasury_staker: User = "treasuryStaker",
    treasury_evm_address: User = "treasuryEvmAddress",
    evm_rebalance_contract: User = "evmRebalanceContract",
});

type Texts = BTreeMap<String, String>;
type OptionalTexts = BTreeMap<String, Option<String>>;
type TextFlags = BTreeMap<String, bool>;
type Flags = BTreeMap<u64, bool>;

choices!(GlobalAction {
    LowerA(String) = "a",
    LowerB(u64) = "b",
    LowerC(BTreeMap<String, u64>) = "c",
    LowerD(String) = "d",
    LowerE(u64) = "e",
    LowerF(String) = "f",
    LowerG(MarginTable) = "g",
    LowerH(BTreeMap<String, PositiveWord>) = "h",
    LowerJ(BTreeMap<String, Byte>) = "j",
    LowerK(bool) = "k",
    LowerL(BTreeSet<Word>) = "l",
    LowerM(u64) = "m",
    LowerN(TextFlags) = "n",
    LowerO(Positive) = "o",
    LowerP(TextFlags) = "p",
    LowerQ(u64) = "q",
    LowerR(BTreeMap<Digest, bool>) = "r",
    LowerS(UserMap<bool>) = "s",
    LowerT = "t",
    LowerU(Texts) = "u",
    LowerV(Texts) = "v",
    LowerW(Texts) = "w",
    LowerX(Vec<u64>) = "x",
    LowerY(bool) = "y",
    LowerZ(String) = "z",
    QuarantineUser((User, bool)) = "A",
    CancelUserOrders((User, Option<Word>)) = "B",
    UserCanLiquidate((User, bool)) = "C",
    UserIsUnrewarded((User, bool)) = "D",
    E(bool) = "E",
    DeployGasAuctionChange((AuctionName, AuctionChange)) = "F",
    G(u64) = "G",
    H(VaultChange) = "H",
    HaltPerpTrading(AssetFlag) = "I",
    J(RegisterAsset) = "J",
    ModifyReferrer(Referrer) = "K",
    ModifyNonCirculatingSupply(Supply) = "L",
    ModifyBroadcaster((User, bool)) = "M",
    ModifyCStakingPeriods(Periods) = "N",
    CValidator(ValidatorChange) = "O",
    P = "P",
    Q(Option<u64>) = "Q",
    SetReserveAccumulator(ReserveAccumulator) = "R",
    UnjailSigner(Signer) = "S",
    T(u64) = "T",
    W(u64) = "W",
    X(u64) = "X",
    Y(bool) = "Y",
    DisableCValidator((User, bool)) = "Z",
    DisableNodeIp((NodeIp, bool)) = "aa",
    LowerBb(Positive) = "bb",
    LowerCc(u64) = "cc",
    SetMaxOiPerSecond((String, Option<u64>)) = "dd",
    LowerEe(bool) = "ee",
    LowerFf(Option<String>) = "ff",
    SetEvmBlockDuration(BlockDuration) = "gg",
    SetEvmPrecompileEnabled(Precompile) = "hh",
    LowerIi(bool) = "ii",
    LowerJj(PositiveByte) = "jj",
    LowerKk(u64) = "kk",
    LowerMm(u64) = "mm",
    EnableQuoteToken(TokenFlag) = "nn",
    LowerOo(bool) = "oo",
    LowerPp(bool) = "pp",
    SetPerpDexTransferLimits(TransferLimits) = "qq",
    SetPerpDexOpenInterestSzCapPerPerp(InterestCap) = "rr",
    SetPerpDexOpenInterestCap(InterestCap) = "ss",
    SetPerpDexDailyPxRange(DailyRange) = "tt",
    SetPerpDexMaxNUsersWithPositions(UserLimit) = "uu",
    LowerVv(bool) = "vv",
    LowerWw(Flags) = "ww",
    LowerXx(Flags) = "xx",
    SetCoreWriterActionEnabled(CoreWriter) = "yy",
    LowerZz(bool) = "zz",
    Aa(bool) = "AA",
    Bb(Contract) = "BB",
    Cc(bool) = "CC",
    Dd(Bole) = "DD",
    Ee(bool) = "EE",
    Ff = "FF",
    SetHip3BackstopLiquidatorParams(Backstop) = "HH",
    SetOutcomeFeeScale(FeeScale) = "II",
    Jj(CrossMargin) = "JJ",
    Kk(bool) = "KK",
    Ll(Outcome) = "LL",
    Oo(String) = "OO",
    Pp(Priority) = "PP",
    Qq(PriorityDelay) = "QQ",
    Rr(u64) = "RR",
    SetReferenceOracleConfig(OracleConfig) = "TT",
    SetOutcomeConstants(OutcomeConstants) = "UU",
    Vv(bool) = "VV",
    Ww(UserMap<bool>) = "WW",
    SetHardPolicy(HardPolicy) = "XX",
    Yy(Option<ValidatorAction>) = "YY",
    Zz(String) = "ZZ",
    ModifyCStakingChangeSignerDelays(SignerDelays) = "aaa",
    SetL1HashAdditionalRequirements(Interval) = "bbb",
    SetFinishedDepositVotePruneDuration(Interval) = "ccc",
    Fff(Routing) = "fff",
    Ggg(OptionalTexts) = "ggg",
    Hhh(Option<String>) = "hhh",
    Iii(OptionalTexts) = "iii",
    Jjj(bool) = "jjj",
    Kkk(Mode) = "kkk",
    SetAqav2InterestEnabled(InterestFlag) = "lll",
    Mmm(Mode) = "mmm",
    Nnn(Option<u64>) = "nnn",
    Ooo(Positive) = "ooo",
    Ppp(OptionalTexts) = "ppp",
    Qqq(Option<EscrowLimits>) = "qqq",
    Rrr(bool) = "rrr",
    Sss(bool) = "sss",
    Ttt = "ttt",
});

fields!(MarginTable {
    description: String = "description",
    tiers: Vec<MarginTier> = "marginTiers",
});
fields!(MarginTier {
    lower_bound: u64 = "lowerBound",
    max_leverage: PositiveByte = "maxLeverage",
});

choices!(AuctionName { H = "H", R = "R", S = "S", });
choices!(AuctionChange { Disabled = "D", Enabled(AuctionParams) = "E", });
fields!(AuctionParams {
    d: Option<Positive> = "d",
    s: Option<u64> = "s",
    i: Option<Positive> = "i",
    m: u64 = "m",
});
choices!(VaultSide { D = "D", U = "U", });
fields!(VaultChange {
    v: User = "v",
    n: Option<String> = "n",
    d: Option<String> = "d",
    c: Option<u64> = "c",
    l: Option<u64> = "l",
    a: Option<bool> = "a",
    w: Option<bool> = "w",
    p: bool = "p",
    s: Option<VaultSide> = "s",
});
fields!(AssetFlag {
    a: Word = "a",
    i: bool = "i",
});
choices!(MarginMode {
    Normal = "normal",
    NoCross = "noCross",
    StrictIsolated = "strictIsolated",
});
fields!(RegisterAsset {
    coin: String = "coin",
    sz_decimals: Byte = "szDecimals",
    oracle_px: String = "oraclePx",
    margin_table_id: PositiveWord = "marginTableId",
    margin_mode: MarginMode = "marginMode",
});
fields!(Referrer { c: String = "c", n: Option<u64> = "n", u: User = "u", });
fields!(Supply { t: u64 = "t", a: Vec<User> = "a", r: Vec<User> = "r", });
fields!(Periods { s: Option<Positive> = "s", j: Option<Positive> = "j", });
fields!(ReserveAccumulator {
    o: u64 = "o",
    d: String = "d",
    m: String = "m",
});
fields!(Signer { s: User = "s" });

// A non-human-readable IPv4 address, encoded as an array of four integers.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Ipv4(pub [Byte; 4]);

impl Value for Ipv4 {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x94)?;
        Ok(Self([
            Byte::read(c, None)?,
            Byte::read(c, None)?,
            Byte::read(c, None)?,
            Byte::read(c, None)?,
        ]))
    }
}

impl Encode for Ipv4 {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

choices!(NodeIp { Ip(Ipv4) = "Ip", });
fields!(ValidatorChange {
    a: ValidatorOperation = "a",
    c: User = "c",
});
choices!(ValidatorOperation {
    Register(Registration) = "register",
    ChangeProfile(ChangeProfile) = "changeProfile",
    Unregister = "unregister",
});
fields!(Registration {
    profile: Profile = "profile",
    unjailed: bool = "unjailed",
    initial_wei: u64 = "initial_wei",
});
fields!(Profile {
    node_ip: NodeIp = "node_ip",
    name: String = "name",
    description: String = "description",
    delegations_disabled: bool = "delegations_disabled",
    commission_bps: u64 = "commission_bps",
    signer: User = "signer",
});
fields!(ChangeProfile {
    node_ip: Option<NodeIp> = "node_ip",
    name: Option<String> = "name",
    description: Option<String> = "description",
    unjailed: bool = "unjailed",
    disable_delegations: Option<bool> = "disable_delegations",
    commission_bps: Option<u64> = "commission_bps",
    signer: Option<User> = "signer",
});

fields!(BlockDuration {
    i: bool = "i",
    s: Positive = "s",
});
fields!(Precompile {
    a: User = "a",
    e: bool = "e",
});
fields!(TokenFlag {
    t: u64 = "t",
    a: bool = "a",
});
fields!(TransferLimits { d: Option<String> = "d", t: u64 = "t", u: u64 = "u", });
fields!(InterestCap { d: Option<String> = "d", o: u64 = "o", });
fields!(DailyRange { d: Option<String> = "d", r: Positive = "r", });
fields!(UserLimit { d: Option<String> = "d", m: u64 = "m", });
fields!(CoreWriter {
    v: Byte = "v",
    a: u64 = "a",
    e: bool = "e",
});

choices!(Contract {
    Link(Account) = "l",
    Flag(bool) = "L",
    Rows(UserMap<u64>) = "i",
    D = "d",
    B = "b",
    Other(bool) = "o",
});
fields!(Account { a: User = "a" });

choices!(BackstopMode { E = "e", X = "x", D = "d", });
fields!(Backstop {
    m: Option<BackstopMode> = "m",
    h: Option<String> = "h",
    s: Option<String> = "s",
    n: Option<u64> = "n",
});
fields!(FeeScale {
    scale: String = "scale",
});
choices!(CrossMargin { Disabled = "disabled", ReduceOnly = "reduceOnly", Enabled = "enabled", });
choices!(Priority { G(PriorityAuction) = "G", P(PriorityGas) = "P", });
choices!(PriorityAuction { Disabled = "D", Enabled(Restart) = "E", });
fields!(Restart {
    n: Positive = "n",
    p: AuctionParams = "p",
});
fields!(PriorityGas { g: u64 = "g" });
fields!(PriorityDelay {
    d: Option<String> = "d",
    upper_d: Option<String> = "D",
    r: Option<String> = "r",
    w: Option<String> = "w",
    e: Option<bool> = "e",
    b: Option<String> = "b",
    m: Option<u64> = "m",
    a: Option<bool> = "a",
    upper_a: Option<String> = "A",
});

choices!(OracleMode { E = "e", A = "a", D = "d", });
choices!(ReferencePrice { UsdtUsdc = "usdtUsdcPx", Native = "nativePx", });
fields!(OracleChange {
    m: Option<OracleMode> = "m",
    n: Option<u64> = "n",
    r: Option<String> = "r",
    k: Option<bool> = "k",
    c: Option<bool> = "c",
});
fields!(OracleConfig {
    d: OracleChange = "d",
    o: BTreeMap<String, OracleChange> = "o",
    s: BTreeMap<ReferencePrice, OracleChange> = "s",
});
fields!(OutcomeConstants {
    mti: Option<u64> = "mti",
    mdo: Option<u64> = "mdo",
    mdod: Option<u64> = "mdod",
    mnd: Option<u64> = "mnd",
    mao: Option<u64> = "mao",
    mnao: Option<u64> = "mnao",
    mnaq: Option<u64> = "mnaq",
    den: Option<bool> = "den",
});
choices!(TrackerName { D = "d", V = "v", L = "l", A = "a", });
fields!(HardPolicy {
    n: TrackerName = "n",
    q: String = "q",
    i: String = "i",
});
fields!(SignerDelays { g: Option<String> = "g", v: Option<String> = "v", });
fields!(Interval { t: String = "t" });
choices!(Routing { B = "b", C(Route) = "c", });
fields!(Route {
    i: u64 = "i",
    a: u64 = "a",
});
choices!(Mode { E = "e", N = "n", T = "t", M(u64) = "m", });
fields!(InterestFlag {
    t: u64 = "t",
    e: bool = "e",
});
fields!(EscrowLimits {
    n: u64 = "n",
    m: Positive = "m",
});

choices!(Bole {
    E(bool) = "e",
    Reserve(Reserve) = "r",
    B(Option<String>) = "b",
    Backstop(BackstopToken) = "btp",
    P(bool) = "P",
    Ps(bool) = "Ps",
    Mu(bool) = "mu",
    F(String) = "f",
    Testnet(BoleUser) = "t",
    Dp(bool) = "dp",
    Du(bool) = "du",
    Pmv(u64) = "pmv",
    Pma(u64) = "pma",
    Pmu(u64) = "pmu",
    RateLimit(RateLimit) = "rl",
    Mbs(u64) = "mbs",
    Adl(Adl) = "adl",
    ResetIndex(ResetIndex) = "ri",
});
fields!(Reserve {
    t: u64 = "t",
    l: Option<String> = "l",
    y: Option<RateCurve> = "y",
    b: Option<u64> = "b",
    s: Option<u64> = "s",
    ub: Option<u64> = "ub",
    us: Option<u64> = "us",
    upper_mp: Option<String> = "Mp",
    mp: Option<String> = "mp",
});
fields!(RateCurve {
    min_rate: String = "min_rate",
    max_rate: String = "max_rate",
    kink_rate: String = "kink_rate",
    kink_utilization: String = "kink_utilization",
});
fields!(BackstopToken {
    t: u64 = "t",
    p: Option<String> = "p",
    upper_p: Option<String> = "P",
    c: Option<u64> = "c",
});
fields!(BoleUser {
    u: User = "u",
    a: BoleAmount = "a",
});
choices!(Operation { Borrow = "borrow", Supply = "supply", Repay = "repay", Withdraw = "withdraw", });
fields!(BoleAmount {
    operation: Operation = "operation",
    token: u64 = "token",
    amount: Option<String> = "amount",
});
fields!(RateLimit {
    pmdl: Option<u64> = "pmdl",
    pmln: Option<u64> = "pmln",
    pmbm: Option<Positive> = "pmbm",
    ubgln: Option<u64> = "ubgln",
    ubglm: Option<Positive> = "ubglm",
    ubuln: Option<u64> = "ubuln",
    ubulm: Option<Positive> = "ubulm",
});
fields!(Adl {
    t: u64 = "t",
    w: u64 = "w",
});
fields!(ResetIndex {
    t: u64 = "t",
    s: bool = "s",
});
