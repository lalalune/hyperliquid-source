#![allow(dead_code, private_interfaces, unused_imports, non_snake_case)]
use node115_alt_trading_action_serialize::{
    outcome::OutcomeDeployOperation,
    types::Address,
    unvalidated::{Unvalidated, UnvalidatedString},
    vote_global::{PerpCoin, Token, TokenName, User},
};
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
struct VoteText(String);
#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
    ValidatorL1Vote(ValidatorL1VoteAction),
}
#[derive(Serialize)]
#[serde(tag = "kind")]
enum ActionB {
    Other(Keep),
    Large([u64; 32]),
    V(ValidatorL1VoteAction),
}
// Method retention only. Neither Action enum models the outer dispatcher.
struct Keep;
#[repr(transparent)]
struct TokenField(Unvalidated<Token>);
impl Serialize for TokenField {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        std::hint::black_box(Self::serialize::<S> as fn(&Self, S) -> _);
        self.0.serialize(s)
    }
}
// Keep the return value opaque at the inner Serialize boundary.

#[repr(transparent)]
struct Outlined<T>(T);
impl<T: Serialize> Serialize for Outlined<T> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let result = self.0.serialize(s);
        #[cfg(infer)]
        return result;
        #[cfg(not(infer))]
        std::hint::black_box(result)
    }
}
impl Serialize for Keep {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        std::hint::black_box(
            S::serialize_struct_variant as fn(S, &'static str, u32, &'static str, usize) -> _,
        );
        std::hint::black_box(
            S::serialize_unit_variant as fn(S, &'static str, u32, &'static str) -> _,
        );
        use node115_alt_trading_action_serialize::types::{L1Map, Text};
        #[cfg(not(control))]
        {
            std::hint::black_box(
                S::serialize_newtype_variant::<L1Map<Text, u32>>
                    as fn(S, &'static str, u32, &'static str, &L1Map<Text, u32>) -> _,
            );
            std::hint::black_box(
                S::serialize_newtype_variant::<L1Map<Text, Text>>
                    as fn(S, &'static str, u32, &'static str, &L1Map<Text, Text>) -> _,
            );
        }
        use node115_alt_trading_action_serialize::{types::DecimalString, vote_global::User};
        use serde::ser::SerializeStructVariant;
        macro_rules! retain {
            ($($t:ty),*) => { $(std::hint::black_box(S::SerializeStructVariant::serialize_field::<$t> as fn(&mut S::SerializeStructVariant, &'static str, &$t) -> _);)* }
        }
        #[cfg(not(control))]
        retain!(
            Option<Unvalidated<u64>>,
            TokenField,
            bool,
            Option<bool>,
            User,
            UnvalidatedString,
            Option<UnvalidatedString>,
            Unvalidated<DecimalString>,
            Option<Unvalidated<DecimalString>>,
            Unvalidated<node115_alt_trading_action_serialize::vote_global::Quantity>
        );
        s.serialize_unit()
    }
}
fn encode<A: Serialize>(a: &A) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec_pretty(a)
}
fn main() {
    alias::keep_json();
    std::hint::black_box(encode::<ActionB> as fn(&ActionB) -> _);
    std::hint::black_box(encode::<Action> as fn(&Action) -> _);
    std::hint::black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
#[derive(Serialize)]
pub enum ValidatorL1VoteAction {
    D(VoteText),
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

#[repr(transparent)]
struct Borrowed<T>(T);
impl<T: Serialize> Serialize for Borrowed<T> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(not(promote))]
        std::hint::black_box(T::serialize::<S> as fn(&T, S) -> _);
        self.0.serialize(s)
    }
}
mod alias {
    use super::Borrowed;
    use super::Outlined;
    use super::TokenField;
    use node115_alt_trading_action_serialize::{
        bytes::Hash,
        outcome::*,
        types::{Address, DecimalString, Index, L1Map, Text},
        unvalidated::*,
        validator::*,
        vote_global::*,
    };
    use std::collections::BTreeSet;
    use std::num::NonZeroU64;
    #[derive(serde::Serialize)]
    struct Window {
        n: u64,
        m: NonZeroU64,
    }
    struct Label(String);
    impl serde::Serialize for Label {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(self.0.as_str())
        }
    }
    struct Title(String);
    impl serde::Serialize for Title {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(self.0.as_str())
        }
    }
    #[derive(serde::Serialize)]
    pub struct VaultChange {
        pub v: Address,
        pub n: Option<Label>,
        pub d: Option<Label>,
        pub c: Option<u64>,
        pub l: Option<u64>,
        pub a: Option<bool>,
        pub w: Option<bool>,
        pub p: bool,
        pub s: Option<Side>,
    }
    #[derive(serde::Serialize)]
    pub struct TokenChange {
        pub d: Option<Label>,
        pub D: Option<Label>,
        pub r: Option<Label>,
        pub w: Option<Label>,
        pub e: Option<bool>,
        pub b: Option<Label>,
        pub m: Option<u64>,
        pub a: Option<bool>,
        pub A: Option<Label>,
    }
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RegisterAsset {
        pub coin: Label,
        pub sz_decimals: u8,
        pub oracle_px: Label,
        pub margin_table_id: MarginTableId,
        pub margin_mode: MarginMode,
    }

    struct List(Vec<Index>);
    impl serde::Serialize for List {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            serde::Serialize::serialize(&self.0, s)
        }
    }

    struct Opt(Option<Quantity>);
    impl serde::Serialize for Opt {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            serde::Serialize::serialize(&self.0, s)
        }
    }

    struct Cross(Hip3CrossMarginTradingMode);
    impl serde::Serialize for Cross {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            std::hint::black_box(serde::Serialize::serialize(&self.0, s))
        }
    }
    pub fn keep_json() {
        type S = &'static mut serde_json::Serializer<
            &'static mut Vec<u8>,
            serde_json::ser::PrettyFormatter<'static>,
        >;
        std::hint::black_box(
            <Borrowed<UnvalidatedVec<User>> as serde::Serialize>::serialize::<S>
                as fn(&Borrowed<UnvalidatedVec<User>>, S) -> _,
        );
        std::hint::black_box(<List as serde::Serialize>::serialize::<S> as fn(&List, S) -> _);
        std::hint::black_box(<Opt as serde::Serialize>::serialize::<S> as fn(&Opt, S) -> _);
        std::hint::black_box(<Cross as serde::Serialize>::serialize::<S> as fn(&Cross, S) -> _);
    }
    type Count = Option<Unvalidated<u64>>;
    type Decimal = Unvalidated<DecimalString>;
    type Duration = Unvalidated<DurationString>;
    #[derive(serde::Serialize)]
    pub enum VoteGlobalAction {
        #[serde(rename = "a")]
        A_(Title),
        #[serde(rename = "b")]
        B_(u64),
        #[serde(rename = "c")]
        C_(L1Map<Text, u64>),
        #[serde(rename = "d")]
        D_(Label),
        #[serde(rename = "e")]
        E_(u64),
        #[serde(rename = "f")]
        F_(Label),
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
        X_(List),
        #[serde(rename = "y")]
        Y_(bool),
        #[serde(rename = "z")]
        Z_(Label),
        A(User, bool),
        B(User, Option<AssetWire>),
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
            t: TokenField,
            a: Borrowed<UnvalidatedVec<User>>,
            r: Borrowed<UnvalidatedVec<User>>,
        },
        M(Broadcaster, bool),
        N {
            s: Outlined<Option<Unvalidated<NonZeroU64>>>,
            j: Outlined<Option<Unvalidated<NonZeroU64>>>,
        },
        O {
            a: CValidatorAction,
            c: CValidator,
        },
        P,
        Q(Option<u64>),
        R {
            o: Unvalidated<Quantity>,
            d: Decimal,
            m: Decimal,
        },
        S {
            s: CSigner,
        },
        T(Quantity),
        W(Outlined<Index>),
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
        Dd_(Borrowed<Unvalidated<PerpCoin>>, Count),
        #[serde(rename = "ee")]
        Ee_(bool),
        #[serde(rename = "ff")]
        Ff_(Option<Label>),
        #[serde(rename = "gg")]
        Gg_ {
            i: bool,
            s: Unvalidated<u64>,
        },
        #[serde(rename = "hh")]
        Hh_ {
            a: Address,
            e: bool,
        },
        #[serde(rename = "ii")]
        Ii_(bool),
        #[serde(rename = "jj")]
        Jj_(Outlined<u8>),
        #[serde(rename = "kk")]
        Kk_(Quantity),
        #[serde(rename = "mm")]
        Mm_(Quantity),
        #[serde(rename = "nn")]
        Nn_ {
            t: TokenField,
            a: bool,
        },
        #[serde(rename = "oo")]
        Oo_(bool),
        #[serde(rename = "pp")]
        Pp_(bool),
        #[serde(rename = "qq")]
        Qq_ {
            d: Option<UnvalidatedString>,
            t: Unvalidated<Quantity>,
            u: Unvalidated<Quantity>,
        },
        #[serde(rename = "rr")]
        Rr_ {
            d: Option<UnvalidatedString>,
            o: Unvalidated<Quantity>,
        },
        #[serde(rename = "ss")]
        Ss_ {
            d: Option<UnvalidatedString>,
            o: Unvalidated<Quantity>,
        },
        #[serde(rename = "tt")]
        Tt_ {
            d: Option<UnvalidatedString>,
            r: Unvalidated<u64>,
        },
        #[serde(rename = "uu")]
        Uu_ {
            d: Option<UnvalidatedString>,
            m: Unvalidated<Quantity>,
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
            a: Unvalidated<Quantity>,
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
            m: Outlined<Option<Hip3BackstopLiquidatorMode>>,
            h: Option<Duration>,
            s: Option<Decimal>,
            n: Count,
        },
        II {
            scale: Decimal,
        },
        JJ(Cross),
        KK(bool),
        LL(OutcomeDeployOperation),
        OO(Label),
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
        YY(Option<super::ValidatorL1VoteAction>),
        ZZ(Label),
        #[serde(rename = "aaa")]
        Aaa_ {
            g: Option<Duration>,
            v: Option<Duration>,
        },
        #[serde(rename = "bbb")]
        Bbb_ {
            t: Borrowed<Duration>,
        },
        #[serde(rename = "ccc")]
        Ccc_ {
            t: Borrowed<Duration>,
        },
        #[serde(rename = "fff")]
        Fff_(Counter),
        #[serde(rename = "ggg")]
        Ggg_(L1Map<Text, Option<Text>>),
        #[serde(rename = "hhh")]
        Hhh_(Option<Label>),
        #[serde(rename = "iii")]
        Iii_(L1Map<PerpCoin, Option<Text>>),
        #[serde(rename = "jjj")]
        Jjj_(bool),
        #[serde(rename = "kkk")]
        Kkk_(Mode),
        #[serde(rename = "lll")]
        Lll_ {
            t: TokenField,
            e: bool,
        },
        #[serde(rename = "mmm")]
        Mmm_(OtherMode),
        #[serde(rename = "nnn")]
        Nnn_(Opt),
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
}
use alias::VoteGlobalAction;
