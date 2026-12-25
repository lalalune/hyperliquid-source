//! The action that carries validator votes on global settings.
//!
//! The enum stands apart from its payload types, as in #115: there the payload writers stay separate
//! functions. Q and nnn hold options of different number types, kk a plain u64 and jj a number
//! that is loaded only after its key is written.
use node115_alt_trading_action_serialize::bytes::Hash;
use node115_alt_trading_action_serialize::outcome::OutcomeDeployOperation;
use node115_alt_trading_action_serialize::types::{Address, DecimalString, Index, L1Map, Plain, Text};
use node115_alt_trading_action_serialize::unvalidated::{Unvalidated, UnvalidatedCollection, UnvalidatedMap, UnvalidatedString, UnvalidatedVec};
use node115_alt_trading_action_serialize::validator::{CSigner, CValidator, CValidatorAction, NodeIp};
use node115_alt_trading_action_serialize::vote_global::*;
use serde::Serialize;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

type Count = Option<Unvalidated<u64>>;
type Decimal = Unvalidated<DecimalString>;
type Duration = Unvalidated<DurationString>;

#[allow(dead_code)]
#[derive(Serialize)]
pub enum VoteGlobalAction {
    #[serde(rename = "a")]
    A_(Title),
    #[serde(rename = "b")]
    B_(u64),
    #[serde(rename = "c")]
    C_(L1Map<Text, u64>),
    #[serde(rename = "d")]
    D_(Text),
    #[serde(rename = "e")]
    E_(u64),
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
    M_(u64),
    #[serde(rename = "n")]
    N_(L1Map<Text, bool>),
    #[serde(rename = "o")]
    O_(NonZeroU64),
    #[serde(rename = "p")]
    P_(L1Map<Text, bool>),
    #[serde(rename = "q")]
    Q_(u64),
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
    X_(Vec<Index>),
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
    G(u64),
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
        s: Option<Unvalidated<u32>>,
        j: Option<Unvalidated<u32>>,
    },
    O {
        a: CValidatorAction,
        c: CValidator,
    },
    P,
    Q(Option<Index>),
    R {
        o: Unvalidated<u64>,
        d: Decimal,
        m: Decimal,
    },
    S {
        s: CSigner,
    },
    T(Value),
    W(Index),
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
    Ff_(Option<Text>),
    #[serde(rename = "gg")]
    Gg_ {
        i: bool,
        s: Unvalidated<Quantity>,
    },
    #[serde(rename = "hh")]
    Hh_ {
        a: Address,
        e: bool,
    },
    #[serde(rename = "ii")]
    Ii_(bool),
    #[serde(rename = "jj")]
    Jj_(Plain<u8>),
    #[serde(rename = "kk")]
    Kk_(Value),
    #[serde(rename = "mm")]
    Mm_(Value),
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
        r: Unvalidated<Quantity>,
    },
    #[serde(rename = "uu")]
    Uu_ {
        d: Option<UnvalidatedString>,
        m: Unvalidated<Value>,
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
    DD(crate::bole::SetBole),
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
    JJ(ModeWire),
    KK(bool),
    LL(OutcomeDeployOperation),
    OO(Text),
    PP(SetGossipPriority),
    QQ(TokenChange),
    RR(Value),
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
    Ooo_(NonZeroU64),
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

pub struct Value(pub u64);
impl Serialize for Value {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}

#[inline(never)]
pub fn retain<T>() {
    use serde::ser::SerializeStructVariant;
    use std::hint::black_box;
    type Sink<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    type Compound<'a> = <Sink<'a> as serde::Serializer>::SerializeStructVariant;
    black_box(Compound::serialize_field::<bool> as *const ());
    black_box(Compound::serialize_field::<Option<bool>> as *const ());
    black_box(Compound::serialize_field::<Option<Decimal>> as *const ());
    black_box(Compound::serialize_field::<Option<Unvalidated<u32>>> as *const ());
    black_box(ModeWire::serialize::<Sink> as *const ());
}
pub struct ModeWire(pub Hip3CrossMarginTradingMode);
impl Serialize for ModeWire {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}
