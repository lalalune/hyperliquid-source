//! Vote and outcome types with derived comparison, from research/work-items/RE-001-node115-alt-vote-ordering.
//! The text type and the sub-deployer types moved to modules of their own, so that their generic functions get other home units.
pub use base_types::{Address, NodeIp};
use crate::l1_map::L1Map;
use crate::names::NameAndDescription;
use crate::sub::SetSubDeployerInput;
pub use crate::text::Text;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

macro_rules! newtype { ($($name:ident $inner:ty),*) => {$( #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct $name(pub $inner); )*}; }
newtype!(DecimalString String, Index u64, Hash [u8; 32]);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Plain<T>(pub T);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum BoleOperation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}

/// Collection from outside whose limits are checked after decoding.
#[derive(Clone, Eq, PartialOrd, Ord)]
pub struct UnvalidatedCollection<T>(pub T);

impl<T> UnvalidatedCollection<T> {
    #[inline]
    fn inner(&self) -> &T {
        &self.0
    }
}

/// Compares through the accessor. That raises the MIR cost of the derived comparisons of `TemplateInstance` and `SettleQuestion2` above rustc's
/// limit of 100, so that LLVM and not the MIR inliner decides about them, as in the node.
impl<T: PartialEq> PartialEq for UnvalidatedCollection<T> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.inner() == other.inner()
    }
}

/// Value from outside that is checked after decoding.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvalidated<T>(pub T);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnvalidatedString(pub UnvalidatedCollection<String>);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnvalidatedMap<K: Ord, V: Ord>(pub UnvalidatedCollection<L1Map<K, V>>);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub Address);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CSigner(pub Address);


#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: UnvalidatedString,
    pub description: UnvalidatedString,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: CSigner,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CValidatorAction {
    Register {
        profile: Unvalidated<CValidatorProfile>,
        unjailed: bool,
        initial_wei: Unvalidated<u64>,
    },
    ChangeProfile {
        node_ip: Option<NodeIp>,
        name: Option<UnvalidatedString>,
        description: Option<UnvalidatedString>,
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<Unvalidated<u64>>,
        signer: Option<CSigner>,
    },
    Unregister,
}

/// One value for each side: names of an outcome, or the tokens of a spot pair.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SideMap<T = Text>(pub [T; 2]);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutcomeArgs {
    pub quote_token: Index,
    pub name_and_description: NameAndDescription,
    pub side_names: SideMap,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutcomeSettlement {
    pub outcome: Index,
    pub settle_fraction: Text,
    pub details: Text,
    pub name_and_description: NameAndDescription,
    pub side_names: SideMap,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum HintKind {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnvalidatedTemplateRole {
    StandaloneOutcome { side_names: SideMap },
    Question,
    QuestionOutcome { parent: Text },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Template {
    pub id: Text,
    pub role: UnvalidatedTemplateRole,
    pub name_and_description: NameAndDescription,
    pub keyword_to_hint: UnvalidatedCollection<L1Map<Text, HintKind>>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PricedTemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
    pub deployer_fee_scale: Text,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegisterTokensAndQuestion {
    pub quote_token: Index,
    pub question_name_and_description: NameAndDescription,
    pub fallback_name_and_description: NameAndDescription,
    pub named_outcomes: UnvalidatedCollection<Vec<NameAndDescription>>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SettleQuestion2 {
    pub question: Index,
    pub outcome_settlements: UnvalidatedCollection<BTreeSet<OutcomeSettlement>>,
    pub name_and_description: NameAndDescription,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegisterTemplateGroup {
    pub question_template: Template,
    pub named_outcome_templates: UnvalidatedCollection<Vec<Template>>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutcomeDeployOperation {
    RegisterTokensAndStandaloneOutcome(OutcomeArgs),
    RegisterTokensAndQuestion(RegisterTokensAndQuestion),
    SettleOutcome(OutcomeSettlement),
    SettleQuestion2(SettleQuestion2),
    ChangeOutcomeDescription {
        outcome: Index,
        description: Text,
    },
    RegisterAndAssociateNamedOutcome {
        question: Index,
        args: OutcomeArgs,
    },
    ChangeQuestionDescription {
        question: Index,
        description: Text,
    },
    RegisterTemplate(Template),
    RegisterTemplateGroup(RegisterTemplateGroup),
    RegisterStandaloneOutcomeFromTemplate(PricedTemplateInstance),
    RegisterQuestionFromTemplate {
        question_template_instance: PricedTemplateInstance,
        named_outcome_template_instances: UnvalidatedCollection<Vec<TemplateInstance>>,
    },
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: Index,
        named_outcome_template_instance: TemplateInstance,
    },
    SetSubDeployers(UnvalidatedCollection<Vec<SetSubDeployerInput>>),
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub Address);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Broadcaster(pub Address);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetWire(pub u32);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PerpCoin(pub String);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Token(pub u64);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenName(pub String);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DurationString(pub DecimalString);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MaxLeverage(pub u8);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MarginTableId(pub u32);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Title(pub String);
/// Whole number that the target keeps apart from plain `u64`; what it counts is unknown.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Quantity(pub u64);

type Count = Option<Unvalidated<u64>>;
type Decimal = Unvalidated<DecimalString>;
type Duration = Unvalidated<DurationString>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum GasAuctionName {
    H,
    R,
    S,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GasAuctionChangeParams {
    pub d: Option<NonZeroU64>,
    pub s: Option<Unvalidated<u64>>,
    pub i: Option<NonZeroU64>,
    pub m: Unvalidated<u64>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum GasAuctionChange {
    E,
    D(GasAuctionChangeParams),
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignatureTrackerName {
    D,
    V,
    L,
    A,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hip3BackstopLiquidatorMode {
    E,
    X,
    D,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleMode {
    E,
    A,
    D,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnvalidatedReferenceOracleConfigChange {
    pub m: Option<ReferenceOracleMode>,
    pub n: Count,
    pub r: Option<Decimal>,
    pub k: Option<bool>,
    pub c: Option<bool>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RawMarginTier {
    pub lower_bound: u64,
    pub max_leverage: MaxLeverage,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RawMarginTable {
    pub description: Text,
    pub margin_tiers: UnvalidatedCollection<Vec<RawMarginTier>>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    D,
    U,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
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

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegisterAsset {
    pub coin: Text,
    pub sz_decimals: u8,
    pub oracle_px: Text,
    pub margin_table_id: MarginTableId,
    pub margin_mode: MarginMode,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetUsdcEvmContract {
    Account { a: Address },
    Flag(bool),
    Rows(UnvalidatedCollection<L1Map<Address, u64>>),
    D,
    B,
    Other(bool),
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hip3CrossMarginTradingMode {
    Disabled,
    ReduceOnly,
    Enabled,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum GossipPriorityGasAuctionChange {
    D,
    E { n: NonZeroU64, p: GasAuctionParams },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetGossipPriority {
    G(GossipPriorityGasAuctionChange),
    P { g: u64 },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GasAuctionParams {
    pub d: Option<NonZeroU64>,
    pub s: Option<u64>,
    pub i: Option<NonZeroU64>,
    pub m: Plain<u64>,
}

#[allow(non_snake_case)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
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

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ValidatorL1VoteAction {
    D(Text),
    Q(User, bool),
    C(Unvalidated<TokenName>, User),
    P(UnvalidatedString, bool),
    G(Unvalidated<PerpCoin>, bool),
    O(OutcomeDeployOperation),
    E {
        token: Unvalidated<Token>,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: Address,
        evm_rebalance_contract: Address,
    },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Counter {
    B,
    C { i: u64, a: u64 },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    E,
    N,
    T,
    M(u64),
}

/// The target compiles `kkk` and `mmm` separately around one `Mode` serializer.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OtherMode(pub Mode);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Window {
    pub n: Plain<u64>,
    pub m: NonZeroU64,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RateCurve {
    pub min_rate: Text,
    pub max_rate: Text,
    pub kink_rate: Text,
    pub kink_utilization: Text,
}

#[allow(non_snake_case)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetBole {
    E(bool),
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
    B(Option<DecimalString>),
    Btp {
        t: Index,
        p: Option<DecimalString>,
        P: Option<DecimalString>,
        c: Option<u64>,
    },
    P(bool),
    Ps(bool),
    Mu(bool),
    F(Text),
    User {
        u: Address,
        a: BoleAmount,
    },
    Dp(bool),
    Du(bool),
    Pmv(u64),
    Pma(u64),
    Pmu(u64),
    Limits {
        pmdl: Option<u64>,
        pmln: Option<u64>,
        pmbm: Option<NonZeroU64>,
        ubgln: Option<u64>,
        ubglm: Option<NonZeroU64>,
        ubuln: Option<u64>,
        ubulm: Option<NonZeroU64>,
    },
    Mbs(u64),
    Adl {
        t: Index,
        w: Unvalidated<u64>,
    },
    Ri {
        t: Index,
        s: bool,
    },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoleAmount {
    pub operation: BoleOperation,
    pub token: Index,
    pub amount: Option<DecimalString>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoteGlobalAction {
    A_(Title),
    B_(Unvalidated<u64>),
    C_(L1Map<Text, u64>),
    D_(Text),
    E_(Unvalidated<u64>),
    F_(Text),
    G_(RawMarginTable),
    H_(L1Map<Text, u32>),
    J_(L1Map<Text, u8>),
    K_(bool),
    L_(BTreeSet<u32>),
    M_(Unvalidated<u64>),
    N_(L1Map<Text, bool>),
    O_(Unvalidated<NonZeroU64>),
    P_(L1Map<Text, bool>),
    Q_(Unvalidated<u64>),
    R_(L1Map<Hash, bool>),
    S_(L1Map<Address, bool>),
    T_,
    U_(L1Map<Text, Text>),
    V_(L1Map<Text, Text>),
    W_(L1Map<Text, Text>),
    X_(Vec<Index>),
    Y_(bool),
    Z_(Text),
    A(User, bool),
    B(User, Option<Unvalidated<u32>>),
    C(User, bool),
    D(User, bool),
    E(bool),
    F(GasAuctionName, GasAuctionChange),
    G(Unvalidated<u64>),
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
        s: Option<NonZeroU64>,
        j: Option<NonZeroU64>,
    },
    O {
        a: CValidatorAction,
        c: CValidator,
    },
    P,
    Q(Option<Unvalidated<u64>>),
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
    X(Unvalidated<u64>),
    Y(bool),
    Z(CValidator, bool),
    Aa_(NodeIp, bool),
    Bb_(Unvalidated<NonZeroU64>),
    Cc_(Unvalidated<u64>),
    Dd_(Unvalidated<PerpCoin>, Count),
    Ee_(bool),
    Ff_(Option<Text>),
    Gg_ {
        i: bool,
        s: Unvalidated<u64>,
    },
    Hh_ {
        a: Address,
        e: bool,
    },
    Ii_(bool),
    Jj_(Unvalidated<u8>),
    Kk_(Quantity),
    Mm_(Quantity),
    Nn_ {
        t: Unvalidated<Token>,
        a: bool,
    },
    Oo_(bool),
    Pp_(bool),
    Qq_ {
        d: Option<UnvalidatedString>,
        t: Unvalidated<u64>,
        u: Unvalidated<u64>,
    },
    Rr_ {
        d: Option<UnvalidatedString>,
        o: Unvalidated<u64>,
    },
    Ss_ {
        d: Option<UnvalidatedString>,
        o: Unvalidated<u64>,
    },
    Tt_ {
        d: Option<UnvalidatedString>,
        r: Unvalidated<u64>,
    },
    Uu_ {
        d: Option<UnvalidatedString>,
        m: Unvalidated<u64>,
    },
    Vv_(bool),
    Ww_(L1Map<Index, bool>),
    Xx_(L1Map<Index, bool>),
    Yy_ {
        v: u8,
        a: Unvalidated<u64>,
        e: bool,
    },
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
    Aaa_ {
        g: Option<Duration>,
        v: Option<Duration>,
    },
    Bbb_ {
        t: Duration,
    },
    Ccc_ {
        t: Duration,
    },
    Fff_(Counter),
    Ggg_(L1Map<Text, Option<Text>>),
    Hhh_(Option<Text>),
    Iii_(L1Map<PerpCoin, Option<Text>>),
    Jjj_(bool),
    Kkk_(Mode),
    Lll_ {
        t: Unvalidated<Token>,
        e: bool,
    },
    Mmm_(OtherMode),
    Nnn_(Option<Quantity>),
    Ooo_(Unvalidated<NonZeroU64>),
    Ppp_(L1Map<PerpCoin, Option<Text>>),
    Qqq_(Option<Window>),
    Rrr_(bool),
    Sss_(bool),
    Ttt_,
}

#[cfg(not(feature = "names-unit"))]
crate::user!(user);
/// Roots of this module's unit: the vote comparison calls the operation comparison twice.
#[cfg(not(feature = "names-unit"))]
#[inline(never)]
pub fn vote_user(a: &VoteGlobalAction, b: &VoteGlobalAction) -> bool {
    std::hint::black_box(<VoteGlobalAction as PartialEq>::eq as *const ());
    a == b
}
