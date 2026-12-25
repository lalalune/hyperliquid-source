//! Global votes: the 114-arm vote enum and the settings enums nested in it.
use super::*;

/// Text taken from a vote before its content is checked.
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct UnvalidatedCollection<T>(pub T);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct UnvalidatedString(pub UnvalidatedCollection<String>);
#[derive(De)] #[serde(bound(deserialize = "K: Deserialize<'de> + Ord, V: Deserialize<'de>"))] pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(bound(deserialize = "K: Deserialize<'de> + Ord"))] pub struct UnvalidatedSet<K>(pub UnvalidatedCollection<std::collections::BTreeSet<K>>);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct AssetWire(pub u32);
/// Seconds written as decimal text.
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct FpDecimalString(pub String);
#[derive(De)] pub struct DurationString(pub FpDecimalString);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Token(pub usize);
#[derive(De, Clone, Copy)] pub struct AssetKind(pub u8);
impl<K: Ord, V> Default for UnvalidatedMap<K, V> { fn default() -> Self { Self(UnvalidatedCollection(L1Map::default())) } }
type Un<T> = Unvalidated<T>;

#[derive(De)] pub enum Side { D, U }
#[derive(De)] pub struct RawMarginTier { #[serde(rename = "lowerBound")] pub lower_bound: Un<u64>, #[serde(rename = "maxLeverage")] pub max_leverage: Un<std::num::NonZeroU8> }
#[derive(De)] pub struct RawMarginTable { pub description: UnvalidatedString, #[serde(rename = "marginTiers")] pub margin_tiers: UnvalidatedVec<RawMarginTier> }
#[derive(De)] #[serde(deny_unknown_fields)] pub struct VoteGlobalVaultModification {
    pub v: Address, #[serde(default)] pub n: Option<UnvalidatedString>, #[serde(default)] pub d: Option<UnvalidatedString>, #[serde(default)] pub c: Option<u64>, #[serde(default)] pub l: Option<u64>,
    #[serde(default)] pub a: Option<bool>, #[serde(default)] pub w: Option<bool>, pub p: bool, #[serde(default)] pub s: Option<Side>,
}
#[derive(De, Default)] #[serde(rename_all = "camelCase")] pub enum MarginMode { #[default] Normal, NoCross, StrictIsolated }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct MarginTableId(pub std::num::NonZeroU32);
#[derive(De)] #[serde(rename_all = "camelCase", deny_unknown_fields)] pub struct RegisterAssetRequest2 { pub coin: UnvalidatedString, pub sz_decimals: Un<u8>, pub oracle_px: Un<String>, pub margin_table_id: MarginTableId, pub margin_mode: MarginMode }
#[derive(De)] pub enum GasAuctionName { H, R, S }
#[derive(De)] pub enum GasAuctionChange { D, E(GasAuctionChangeParams) }
#[derive(De)] #[serde(deny_unknown_fields)] pub struct GasAuctionChangeParams { pub d: Option<Un<std::num::NonZeroU64>>, pub s: Option<Un<u64>>, pub i: Option<Un<std::num::NonZeroU64>>, pub m: Un<u64> }
#[derive(De)] pub enum LiquidatorMode { #[serde(rename = "e")] Enable, #[serde(rename = "x")] Exclude, #[serde(rename = "d")] Disable }
#[derive(De)] #[serde(rename_all = "camelCase")] pub enum Hip3CrossMarginTradingMode { Disabled, ReduceOnly, Enabled }
#[derive(De)] #[serde(deny_unknown_fields)] pub struct NewPriorityRateDelayParams {
    pub d: Option<Un<DurationString>>, #[serde(rename = "D")] pub d2: Option<Un<DurationString>>, pub r: Option<Un<String>>, pub w: Option<Un<DurationString>>, pub e: Option<bool>,
    pub b: Option<Un<DurationString>>, pub m: Option<Un<u64>>, pub a: Option<bool>, #[serde(rename = "A")] pub a2: Option<Un<DurationString>>,
}
#[derive(De)] pub enum ReferenceOracleMode { #[serde(rename = "e")] Enable, #[serde(rename = "a")] Auto, #[serde(rename = "d")] Disable }
#[derive(De)] #[serde(deny_unknown_fields)] pub struct UnvalidatedReferenceOracleConfigChange { pub m: Option<ReferenceOracleMode>, #[serde(default)] pub n: Option<Un<usize>>, #[serde(default)] pub r: Option<Un<String>>, #[serde(default)] pub k: Option<bool>, #[serde(default)] pub c: Option<bool> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub enum ReferenceOracleScalar { UsdtUsdcPx, NativePx }
#[derive(De)] pub enum SignatureTrackerName { #[serde(rename = "d")] D, #[serde(rename = "v")] V, #[serde(rename = "l")] L, #[serde(rename = "a")] A }
#[derive(De)] #[serde(deny_unknown_fields)] pub struct EvmEscrowLimits { pub n: Un<u64>, pub m: Un<std::num::NonZeroU64> }

#[derive(De)] #[serde(deny_unknown_fields)] pub enum SetUsdcEvmContract {
    #[serde(rename = "d")] Disable, #[serde(rename = "b")] Block, #[serde(rename = "l")] Link { a: Address }, #[serde(rename = "L")] Linked(bool),
    #[serde(rename = "i")] Initial(UnvalidatedMap<User, u64>), #[serde(rename = "o")] Open(bool),
}
#[derive(De)] #[serde(deny_unknown_fields)] pub enum GossipPriorityGasAuctionChange { #[serde(rename = "D")] Disable, #[serde(rename = "E")] EnableAndRestart { n: Un<u64>, p: GasAuctionChangeParams } }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum SetGossipPriority { G(GossipPriorityGasAuctionChange), #[serde(rename = "P")] Params { g: Un<u64> } }
#[derive(De)] pub enum SetUsdcRouting { #[serde(rename = "b")] Bridge, #[serde(rename = "c")] PreferCctp { i: Un<u64>, a: Un<u64> } }
#[derive(De)] pub enum TwapSettings { #[serde(rename = "e")] E, #[serde(rename = "n")] N, #[serde(rename = "t")] T, #[serde(rename = "m")] M(Un<u64>) }
#[derive(De)] pub enum TrailingStopSettings { #[serde(rename = "e")] E, #[serde(rename = "n")] N, #[serde(rename = "t")] T, #[serde(rename = "m")] M(Un<u64>) }

#[derive(De)] pub struct RawRateCurve { pub min_rate: Un<String>, pub max_rate: Un<String>, pub kink_rate: Un<String>, pub kink_utilization: Un<String> }
#[derive(De)] #[serde(rename_all = "camelCase")] pub enum BoleOperation { Supply, Withdraw, Repay, Borrow }
#[derive(De)] #[serde(deny_unknown_fields)] pub struct BoleAction { pub operation: BoleOperation, pub token: Un<Token>, pub amount: Option<Un<String>> }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum SetBole {
    #[serde(rename = "e")] Enabled(bool),
    #[serde(rename = "r")] Reserve { t: Un<Token>, l: Option<Un<String>>, y: Option<RawRateCurve>, b: Option<Un<u64>>, s: Option<Un<u64>>, ub: Option<Un<u64>>, us: Option<Un<u64>>, #[serde(rename = "Mp")] max_px: Option<Un<String>>, mp: Option<Un<String>> },
    #[serde(rename = "b")] Backstop(Option<Un<DurationString>>),
    #[serde(rename = "btp")] BackstopLiquidatorTokenParams { t: Un<Token>, p: Option<Un<String>>, #[serde(rename = "P")] max_px: Option<Un<String>>, c: Option<Un<u64>> },
    P(bool), Ps(bool), #[serde(rename = "mu")] Mu(bool), #[serde(rename = "f")] F(Un<String>),
    #[serde(rename = "t")] TestnetAction { u: User, a: BoleAction },
    #[serde(rename = "dp")] Dp(bool), #[serde(rename = "du")] Du(bool), #[serde(rename = "pmv")] Pmv(Un<u64>), #[serde(rename = "pma")] Pma(Un<u64>), #[serde(rename = "pmu")] Pmu(Un<u64>),
    #[serde(rename = "rl")] RateLimit { pmdl: Option<Un<usize>>, pmln: Option<Un<usize>>, pmbm: Option<Un<std::num::NonZeroU64>>, ubgln: Option<Un<usize>>, ubglm: Option<Un<std::num::NonZeroU64>>, ubuln: Option<Un<usize>>, ubulm: Option<Un<std::num::NonZeroU64>> },
    #[serde(rename = "mbs")] Mbs(Un<u64>),
    #[serde(rename = "adl")] Adl { t: Un<Token>, w: Un<u64> },
    #[serde(rename = "ri")] ResetIndex { t: Un<Token>, s: bool },
}

#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct UnvalidatedOutcomeNameAndDescription(pub UnvalidatedString, pub UnvalidatedString);
/// One value for each of the two sides.
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct SideMap<T>(pub [T; 2]);
type SideNames = SideMap<UnvalidatedString>;
#[derive(De, Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct TemplateId(pub String);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub enum KeywordHint { DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")] pub enum UnvalidatedTemplateRole {
    StandaloneOutcome { side_names: SideNames }, Question, QuestionOutcome { parent: TemplateId } }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct RegisterTokensAndOutcomeArgs { pub quote_token: Un<Token>, pub name_and_description: UnvalidatedOutcomeNameAndDescription, pub side_names: SideNames }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct RegisterTokensAndQuestionArgs { pub quote_token: Un<Token>, pub question_name_and_description: UnvalidatedOutcomeNameAndDescription, pub fallback_name_and_description: UnvalidatedOutcomeNameAndDescription, pub named_outcomes: UnvalidatedVec<UnvalidatedOutcomeNameAndDescription> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct SettleOutcomeArgs { pub outcome: Un<u64>, pub settle_fraction: Un<String>, pub details: UnvalidatedString, pub name_and_description: UnvalidatedOutcomeNameAndDescription, pub side_names: SideNames }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct SettleQuestionArgs { pub question: Un<u64>, pub outcome_settlements: UnvalidatedSet<SettleOutcomeArgs>, pub name_and_description: UnvalidatedOutcomeNameAndDescription }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct RegisterTemplateArgs { pub id: TemplateId, pub role: UnvalidatedTemplateRole, pub name_and_description: UnvalidatedOutcomeNameAndDescription, pub keyword_to_hint: L1Map<String, KeywordHint> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct RegisterTemplateGroupArgs { pub question_template: RegisterTemplateArgs, pub named_outcome_templates: UnvalidatedVec<RegisterTemplateArgs> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct UnvalidatedTemplateInstance { pub id: TemplateId, pub keyword_to_value: L1Map<String, String>, pub deployer_fee_scale: Un<FpDecimalString> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub struct UnvalidatedNamedOutcomeTemplateInstance { pub id: TemplateId, pub keyword_to_value: L1Map<String, String> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")] pub enum OutcomeDeployOperation {
    RegisterTokensAndStandaloneOutcome(RegisterTokensAndOutcomeArgs), RegisterTokensAndQuestion(RegisterTokensAndQuestionArgs), SettleOutcome(SettleOutcomeArgs), SettleQuestion2(SettleQuestionArgs),
    ChangeOutcomeDescription { outcome: Un<u64>, description: UnvalidatedString }, RegisterAndAssociateNamedOutcome { question: Un<u64>, args: RegisterTokensAndOutcomeArgs },
    ChangeQuestionDescription { question: Un<u64>, description: UnvalidatedString }, RegisterTemplate(RegisterTemplateArgs), RegisterTemplateGroup(RegisterTemplateGroupArgs),
    RegisterStandaloneOutcomeFromTemplate(UnvalidatedTemplateInstance), RegisterQuestionFromTemplate { question_template_instance: UnvalidatedTemplateInstance, named_outcome_template_instances: UnvalidatedVec<UnvalidatedNamedOutcomeTemplateInstance> },
    RegisterAndAssociateNamedOutcomeFromTemplate { question: Un<u64>, named_outcome_template_instance: UnvalidatedNamedOutcomeTemplateInstance }, SetSubDeployers(UnvalidatedVec<SetSubDeployerInput>),
}
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub enum OutcomeSubDeployerActionVariant { RegisterAndAssociateNamedOutcomeFromTemplate, RegisterQuestionFromTemplate, RegisterStandaloneOutcomeFromTemplate, SettleOutcome, SettleQuestion }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct SetSubDeployerInput { pub variant: OutcomeSubDeployerActionVariant, pub user: User, pub allowed: bool }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all_fields = "camelCase", deny_unknown_fields)] pub enum ValidatorL1VoteAction {
    D(Un<String>), #[serde(rename = "Q")] QuarantineUser(User, bool), #[serde(rename = "C")] CanonicalTokenDeployer(Un<String>, User), #[serde(rename = "P")] DisablePerpDex(Un<String>, bool),
    #[serde(rename = "G")] AllowHip3GrowthMode(Un<String>, bool), O(OutcomeDeployOperation),
    #[serde(rename = "E")] ModifyAqav2 { token: Un<Token>, technical_staker: User, treasury_staker: User, treasury_evm_address: Address, evm_rebalance_contract: Address },
}

macro_rules! votes {
    (@ [$($o:tt)*] $c:literal $n:ident $p:tt, $($r:tt)*) => { votes!{@ [$($o)* #[serde(rename = $c)] $n $p,] $($r)*} };
    (@ [$($o:tt)*] $c:literal $n:ident, $($r:tt)*) => { votes!{@ [$($o)* #[serde(rename = $c)] $n,] $($r)*} };
    (@ [$($o:tt)*]) => { #[derive(De)] pub enum VoteGlobalAction { $($o)* } };
    ($($v:tt)*) => { votes!{@ [] $($v)*} }; }
votes! {
    "a" A0(UnvalidatedString), "b" B0(Un<u64>), "c" C0(UnvalidatedMap<String, u64>), "d" D0(Un<String>), "e" E0(Un<u64>), "f" F0(Un<String>), "g" G0(RawMarginTable),
    "h" H0(UnvalidatedMap<String, u32>), "j" J0(UnvalidatedMap<String, u8>), "k" K0(bool), "l" L0(UnvalidatedSet<AssetWire>), "m" M0(Un<u64>), "n" N0(UnvalidatedMap<String, bool>),
    "o" O0(Un<std::num::NonZeroU64>), "p" P0(UnvalidatedMap<String, bool>), "q" Q0(Un<u64>), "r" R0(UnvalidatedMap<Hash32, bool>), "s" S0(UnvalidatedMap<User, bool>), "t" T0,
    "u" U0(UnvalidatedMap<String, String>), "v" V0(UnvalidatedMap<String, String>), "w" W0(UnvalidatedMap<String, String>), "x" X0(UnvalidatedVec<Un<u64>>), "y" Y0(bool), "z" Z0(Un<String>),
    "A" QuarantineUser(User, bool), "B" CancelUserOrders(User, Option<Un<u32>>), "C" UserCanLiquidate(User, bool), "D" UserIsUnrewarded(User, bool), "E" E1(bool),
    "F" DeployGasAuctionChange(GasAuctionName, GasAuctionChange), "G" G1(Un<u64>), "H" H1(VoteGlobalVaultModification), "I" HaltPerpTrading { a: AssetWire, i: bool }, "J" J1(RegisterAssetRequest2),
    "K" ModifyReferrer { c: String, n: Option<Un<u64>>, u: User }, "L" ModifyNonCirculatingSupply { t: Un<u64>, a: UnvalidatedVec<User>, r: UnvalidatedVec<User> }, "M" ModifyBroadcaster(User, bool),
    "N" ModifyCStakingPeriods { s: Option<Un<std::num::NonZeroU64>>, j: Option<Un<std::num::NonZeroU64>> }, "O" CValidator { a: CValidatorAction, c: super::CValidator }, "P" P1, "Q" Q1(Option<Un<u64>>),
    "R" SetReserveAccumulator { o: Un<u64>, d: Un<String>, m: Un<String> }, "S" UnjailSigner { s: User }, "T" T1(Un<usize>), "W" W1(Un<Token>), "X" X1(Un<u64>), "Y" Y1(bool), "Z" DisableCValidator(super::CValidator, bool),
    "aa" DisableNodeIp(NodeIp, bool), "bb" Bb(Un<std::num::NonZeroU64>), "cc" Cc(Un<u64>), "dd" SetMaxOiPerSecond(String, Option<Un<u64>>), "ee" Ee(bool), "ff" Ff(Option<Un<DurationString>>),
    "gg" SetEvmBlockDuration { i: bool, s: Un<std::num::NonZeroU64> }, "hh" SetEvmPrecompileEnabled { a: Address, e: bool }, "ii" Ii(bool), "jj" Jj(Un<std::num::NonZeroU8>), "kk" Kk(Un<usize>), "mm" Mm(Un<usize>),
    "nn" EnableQuoteToken { t: Un<u64>, a: bool }, "oo" Oo(bool), "pp" Pp(bool), "qq" SetPerpDexTransferLimits { d: Option<String>, t: Un<u64>, u: Un<u64> },
    "rr" SetPerpDexOpenInterestSzCapPerPerp { d: Option<String>, o: Un<u64> }, "ss" SetPerpDexOpenInterestCap { d: Option<String>, o: Un<u64> }, "tt" SetPerpDexDailyPxRange { d: Option<String>, r: Un<std::num::NonZeroU64> },
    "uu" SetPerpDexMaxNUsersWithPositions { d: Option<String>, m: Un<usize> }, "vv" Vv(bool), "ww" Ww(UnvalidatedMap<u64, bool>), "xx" Xx(UnvalidatedMap<u64, bool>),
    "yy" SetCoreWriterActionEnabled { v: Un<AssetKind>, a: Un<u64>, e: bool }, "zz" Zz(bool), "AA" Aa(bool), "BB" Bb2(SetUsdcEvmContract), "CC" Cc2(bool), "DD" Dd(SetBole), "EE" Ee2(bool), "FF" Ff2,
    "HH" SetHip3BackstopLiquidatorParams { m: Option<LiquidatorMode>, h: Option<Un<DurationString>>, s: Option<Un<String>>, n: Option<Un<usize>> }, "II" SetOutcomeFeeScale { scale: Un<String> }, "JJ" Jj2(Hip3CrossMarginTradingMode),
    "KK" Kk2(bool), "LL" Ll(OutcomeDeployOperation), "OO" Oo2(Un<String>), "PP" Pp2(SetGossipPriority), "QQ" Qq2(NewPriorityRateDelayParams), "RR" Rr2(Un<usize>),
    "TT" SetReferenceOracleConfig { d: UnvalidatedReferenceOracleConfigChange, o: UnvalidatedMap<String, UnvalidatedReferenceOracleConfigChange>, #[serde(default)] s: UnvalidatedMap<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange> },
    "UU" SetOutcomeConstants { mti: Option<Un<usize>>, mdo: Option<Un<usize>>, mdod: Option<Un<usize>>, mnd: Option<Un<usize>>, mao: Option<Un<usize>>, mnao: Option<Un<usize>>, mnaq: Option<Un<usize>>, den: Option<bool> },
    "VV" Vv2(bool), "WW" Ww2(UnvalidatedMap<User, bool>), "XX" SetHardPolicy { n: SignatureTrackerName, q: Un<String>, i: Un<String> }, "YY" Yy2(Option<ValidatorL1VoteAction>), "ZZ" Zz2(Un<String>),
    "aaa" ModifyCStakingChangeSignerDelays { g: Option<Un<DurationString>>, v: Option<Un<DurationString>> }, "bbb" SetL1HashAdditionalRequirements { t: Un<DurationString> }, "ccc" SetFinishedDepositVotePruneDuration { t: Un<DurationString> },
    "fff" Fff(SetUsdcRouting), "ggg" Ggg(UnvalidatedMap<String, Option<String>>), "hhh" Hhh(Option<Un<DurationString>>), "iii" Iii(UnvalidatedMap<String, Option<String>>), "jjj" Jjj(bool), "kkk" Kkk(TwapSettings),
    "lll" SetAqav2InterestEnabled { t: Un<u64>, e: bool }, "mmm" Mmm(TrailingStopSettings), "nnn" Nnn(Option<Un<u64>>), "ooo" Ooo(Un<std::num::NonZeroU64>), "ppp" Ppp(UnvalidatedMap<String, Option<String>>),
    "qqq" Qqq(Option<EvmEscrowLimits>), "rrr" Rrr(bool), "sss" Sss(bool), "ttt" Ttt,
}
/// Per-validator tracker of L1 votes; the string `struct ValidatorL1VoteTracker with 4 elements` and the field names
/// `prune_bucket_guard`, `at2`, `active` and `hc` are in #115. Fields of `ValidatorHardPolicy` (2 elements) are not
/// referenced by the tracker decoders; the names here are ours.
#[derive(De)] pub struct ValidatorHardPolicy { pub q: f64, pub i: f64 }
#[derive(De)] pub struct L1VoteStakes { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }
#[derive(De)] pub struct ActionTracker { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: L1VoteStakes }
#[derive(De)] pub struct ValidatorL1VoteTracker {
    pub prune_bucket_guard: BucketGuard, #[serde(default)] pub at2: L1Map<ValidatorL1VoteAction, ActionTracker>, pub active: bool, pub hc: ValidatorHardPolicy,
}
/// Turns the tree form of an `L1Map` back into its ring form, as removals below the threshold do; it gives the tree
/// iterator of the vote map a second user.
#[cfg(feature = "vote-rows")]
#[inline(never)]
fn small_rows<K, V>(m: std::collections::BTreeMap<K, V>) -> VecDeque<(K, V)> { m.into_iter().collect() }
pub fn run_tracker(b: &[u8]) {
    use_it::<ValidatorL1VoteTracker>(b);
    #[cfg(feature = "vote-rows")]
    std::hint::black_box(small_rows::<ValidatorL1VoteAction, ActionTracker> as fn(_) -> _);
}
pub fn run(b: &[u8]) { use_it::<VoteGlobalAction>(b); use_it::<Option<VoteGlobalAction>>(b); }
