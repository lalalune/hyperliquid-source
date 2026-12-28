//! #115 VoteGlobalAction, keyed by the short names at 0x28ebdf0 and
//! 0x28e3f50. The names are case-sensitive. No execution rules are implied.
use super::{
    outcome::{labels, record, OutcomeOperation, ValidatorL1Vote},
    perp::{AssetRequest2, MarginTable},
    Address, CValidator, ContainerMode, Decode, LengthOverflow, Reader, WriteValue, Writer,
};
use crate::user::{BorrowLendOperation, VoteGlobalSelector};
use crate::variants::ACTION_VARIANTS;
use std::net::Ipv4Addr;
use std::num::NonZeroU64;

impl WriteValue for () {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.bytes.push(0xc0);
        Ok(())
    }
}
impl Decode<'_> for () {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.expect(0xc0)
    }
}
impl WriteValue for NonZeroU64 {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        self.get().write(w)
    }
}
impl Decode<'_> for NonZeroU64 {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        Self::new(u64::read(r)?)
    }
}
impl<'b, T> WriteValue for &'b Option<T>
where
    &'b T: WriteValue,
{
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        self.as_ref().write(w)
    }
}

record!(Rates<'a> {
    min_rate: &'a str => "min_rate",
    max_rate: &'a str => "max_rate",
    kink_rate: &'a str => "kink_rate",
    kink_utilization: &'a str => "kink_utilization",
});
record!(DdR<'a> {
    t: u64 => "t",
    l: Option<&'a str> => "l",
    y: Option<Rates<'a>> => "y",
    b: Option<u64> => "b",
    s: Option<u64> => "s",
    ub: Option<u64> => "ub",
    us: Option<u64> => "us",
    upper_mp: Option<&'a str> => "Mp",
    mp: Option<&'a str> => "mp",
});
record!(DdBtp<'a> {
    t: u64 => "t",
    p: Option<&'a str> => "p",
    upper_p: Option<&'a str> => "P",
    c: Option<u64> => "c",
});
record!(BorrowLend<'a> {
    operation: BorrowLendOperation => "operation",
    token: u64 => "token",
    amount: Option<&'a str> => "amount",
});
record!(DdT<'a> {
    u: Address => "u",
    a: BorrowLend<'a> => "a",
});
record!(DdRl {
    pmdl: Option<u64> => "pmdl",
    pmln: Option<u64> => "pmln",
    pmbm: Option<NonZeroU64> => "pmbm",
    ubgln: Option<u64> => "ubgln",
    ubglm: Option<NonZeroU64> => "ubglm",
    ubuln: Option<u64> => "ubuln",
    ubulm: Option<NonZeroU64> => "ubulm",
});
record!(DdAdl { t: u64 => "t", w: u64 => "w" });
record!(DdRi { t: u64 => "t", s: bool => "s" });

labels!(Side { D => "D", U => "U" });
record!(VoteH<'a> {
    v: Address => "v",
    n: Option<&'a str> => "n",
    d: Option<&'a str> => "d",
    c: Option<u64> => "c",
    l: Option<u64> => "l",
    a: Option<bool> => "a",
    w: Option<bool> => "w",
    p: bool => "p",
    s: Option<Side> => "s",
});
record!(VoteI { a: u32 => "a", i: bool => "i" });
record!(VoteK<'a> { c: &'a str => "c", n: Option<u64> => "n", u: Address => "u" });
record!(VoteL { t: u64 => "t", a: Vec<Address> => "a", r: Vec<Address> => "r" });
record!(VoteN { s: Option<NonZeroU64> => "s", j: Option<NonZeroU64> => "j" });
record!(VoteO<'a> { a: CValidator<'a> => "a", c: Address => "c" });
record!(VoteR<'a> { o: u64 => "o", d: &'a str => "d", m: &'a str => "m" });
record!(VoteS { s: Address => "s" });
record!(VoteGg { i: bool => "i", s: u64 => "s" });
record!(VoteHh { a: Address => "a", e: bool => "e" });
record!(VoteNn { t: u64 => "t", a: bool => "a" });
record!(VoteQq<'a> { d: Option<&'a str> => "d", t: u64 => "t", u: u64 => "u" });
record!(VoteRr<'a> { d: Option<&'a str> => "d", o: u64 => "o" });
record!(VoteTt<'a> { d: Option<&'a str> => "d", r: u64 => "r" });
record!(VoteUu<'a> { d: Option<&'a str> => "d", m: u64 => "m" });
record!(VoteYy { v: u8 => "v", a: u64 => "a", e: bool => "e" });

labels!(HhMode { E => "e", X => "x", D => "d" });
record!(UpperHh<'a> {
    m: Option<HhMode> => "m",
    h: Option<&'a str> => "h",
    s: Option<&'a str> => "s",
    n: Option<u64> => "n",
});
record!(UpperIi<'a> { scale: &'a str => "scale" });
labels!(UpperJj { Disabled => "disabled", ReduceOnly => "reduceOnly", Enabled => "enabled" });
record!(UpperQq<'a> {
    d: Option<&'a str> => "d",
    upper_d: Option<&'a str> => "D",
    r: Option<&'a str> => "r",
    w: Option<&'a str> => "w",
    e: Option<bool> => "e",
    b: Option<&'a str> => "b",
    m: Option<u64> => "m",
    a: Option<bool> => "a",
    upper_a: Option<&'a str> => "A",
});
labels!(TtMode { E => "e", A => "a", D => "d" });
labels!(ScalarKey { UsdtUsdcPx => "usdtUsdcPx", NativePx => "nativePx" });
// TT emits all five slots. Native m=3 and k/c=2 each encode nil.
record!(Setting<'a> {
    m: Option<TtMode> => "m",
    n: Option<u64> => "n",
    r: Option<&'a str> => "r",
    k: Option<bool> => "k",
    c: Option<bool> => "c",
});
impl Copy for Setting<'_> {}
impl WriteValue for Setting<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        (&self).write(w)
    }
}
record!(UpperTt<'a> {
    d: Setting<'a> => "d",
    o: Vec<(&'a str,Setting<'a>)> => "o",
    s: Vec<(ScalarKey,Setting<'a>)> => "s",
});
record!(UpperUu {
    mti: Option<u64> => "mti",
    mdo: Option<u64> => "mdo",
    mdod: Option<u64> => "mdod",
    mnd: Option<u64> => "mnd",
    mao: Option<u64> => "mao",
    mnao: Option<u64> => "mnao",
    mnaq: Option<u64> => "mnaq",
    den: Option<bool> => "den",
});
labels!(XxName { D => "d", V => "v", L => "l", A => "a" });
record!(UpperXx<'a> { n: XxName => "n", q: &'a str => "q", i: &'a str => "i" });
record!(VoteAaa<'a> { g: Option<&'a str> => "g", v: Option<&'a str> => "v" });
record!(VoteBbb<'a> { t: &'a str => "t" });
record!(VoteLll { t: u64 => "t", e: bool => "e" });
record!(VoteQqq { n: u64 => "n", m: NonZeroU64 => "m" });

// Unit cases use a string. Other cases always use one key, even when
// the payload is written as an array.
macro_rules! tagged {
    ($name:ident { $($unit:ident => $plain:literal,)* ; $($variant:ident($ty:ty) => $key:literal),+ $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum $name { $($unit,)* $($variant($ty)),+ }
        impl WriteValue for &$name {
            fn write(self,w:&mut Writer)->Result<(),LengthOverflow>{
                match self {
                    $($name::$unit => $plain.write(w),)*
                    $($name::$variant(item)=>{
                        w.bytes.push(0x81);
                        $key.write(w)?;
                        item.write(w)
                    }),+
                }
            }
        }
        impl Decode<'_> for $name {
            fn read(r:&mut Reader<'_>)->Option<Self>{
                if r.peek()?!=0x81 {
                    return match <&str>::read(r)? {
                        $($plain=>Some(Self::$unit),)*
                        _=>None,
                    };
                }
                r.expect(0x81)?;
                match <&str>::read(r)? {
                    $($key=>Some(Self::$variant(Decode::read(r)?)),)+
                    _=>None,
                }
            }
        }
    }
}

record!(Parameters {
    d: Option<NonZeroU64> => "d",
    s: Option<u64> => "s",
    i: Option<NonZeroU64> => "i",
    m: u64 => "m",
});
labels!(FKey { H => "H", R => "R", S => "S" });
tagged!(FValue { D => "D", ; E(Parameters) => "E" });

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteF(pub FKey, pub FValue);
impl WriteValue for &VoteF {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        (self.0, &self.1).write(w)
    }
}
impl Decode<'_> for VoteF {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let (key, value) = Decode::read(r)?;
        Some(Self(key, value))
    }
}
record!(BbAddress { a: Address => "a" });
tagged!(UpperBb {
    D => "d", B => "b", ;
    LowerL(BbAddress) => "l", UpperL(bool) => "L",
    I(Vec<(Address,u64)>) => "i", O(bool) => "o",
});
record!(PpParameters { n: u64 => "n", p: Parameters => "p" });
record!(PpGroup { g: u64 => "g" });
tagged!(PpG { D => "D", ; E(PpParameters) => "E" });
tagged!(UpperPp { ; G(PpG) => "G", P(PpGroup) => "P" });
record!(FffC { i: u64 => "i", a: u64 => "a" });
tagged!(VoteFff { B => "b", ; C(FffC) => "c" });
tagged!(VoteKkk { E => "e", N => "n", T => "t", ; M(u64) => "m" });

// Inside the O vote the unit case is a bare string. The top-level
// CValidator action instead includes the unregister key and nil.
impl WriteValue for CValidator<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        if self == Self::Unregister {
            return "unregister".write(w);
        }
        let mut inner = Writer {
            bytes: vec![0x80],
            mode: ContainerMode::Map,
        };
        self.write_child(&mut inner, w.mode)?;
        w.bytes.extend(inner.bytes);
        Ok(())
    }
}
impl<'a> Decode<'a> for CValidator<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if r.peek()? != 0x81 {
            return (<&str>::read(r)? == "unregister").then_some(Self::Unregister);
        }
        r.expect(0x81)?;
        let key = <&str>::read(r)?;
        let count = r.structure()?;
        Self::read_child(r, key, count)
    }
}
impl WriteValue for &ValidatorL1Vote<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        let mut inner = Writer {
            bytes: vec![0x80],
            mode: ContainerMode::Map,
        };
        self.write_child(&mut inner, w.mode)?;
        w.bytes.extend(inner.bytes);
        Ok(())
    }
}
impl<'a> Decode<'a> for ValidatorL1Vote<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.expect(0x81)?;
        let mode = r.mode;
        r.mode = ContainerMode::Map;
        let value = Self::read_child(r, mode == ContainerMode::Array)?;
        r.mode = mode;
        Some(value)
    }
}

// Use the exact public labels. For DD the suffix is the child label.
// The number is a native selector word, before the two table lookups.
macro_rules! votes {
    ($($word:literal => $name:ident($ty:ty)),+ $(,)?) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum GlobalVote<'a> { $($name($ty)),+ }

        impl<'a> GlobalVote<'a> {
            pub fn selector(&self) -> VoteGlobalSelector {
                let word = match self { $(Self::$name(_)=> $word),+ };
                VoteGlobalSelector::from_native_word(word).expect("valid vote selector")
            }
            fn write_payload(&self,w:&mut Writer)->Result<(),LengthOverflow>{
                match self { $(Self::$name(item)=>item.write(w)),+ }
            }
            pub(in crate::user) fn read_payload(r:&mut Reader<'a>,selector:VoteGlobalSelector)->Option<Self>{
                // Native words 0, 1 and 3 all encode DD.r. Its b field
                // retains the distinction between absent and present.
                let word=match selector.child() {
                    Some(child)=>child+2,
                    None=>selector.index()+20,
                };
                match word { $($word=>Some(Self::$name(Decode::read(r)?)),)+ _=>None }
            }
        }
    }
}
votes! {
    2 => DD_e(bool),
    3 => DD_r(DdR<'a>),
    4 => DD_b(Option<&'a str>),
    5 => DD_btp(DdBtp<'a>),
    6 => DD_P(bool),
    7 => DD_Ps(bool),
    8 => DD_mu(bool),
    9 => DD_f(&'a str),
    10 => DD_t(DdT<'a>),
    11 => DD_dp(bool),
    12 => DD_du(bool),
    13 => DD_pmv(u64),
    14 => DD_pma(u64),
    15 => DD_pmu(u64),
    16 => DD_rl(DdRl),
    17 => DD_mbs(u64),
    18 => DD_adl(DdAdl),
    19 => DD_ri(DdRi),
    20 => a(&'a str),
    21 => b(u64),
    22 => c(Vec<(&'a str,u64)>),
    23 => d(&'a str),
    24 => e(u64),
    25 => f(&'a str),
    26 => g(MarginTable<'a>),
    27 => h(Vec<(&'a str,u32)>),
    28 => j(Vec<(&'a str,u8)>),
    29 => k(bool),
    30 => l(Vec<u32>),
    31 => m(u64),
    32 => n(Vec<(&'a str,bool)>),
    33 => o(u64),
    34 => p(Vec<(&'a str,bool)>),
    35 => q(u64),
    36 => r(Vec<([u8;32],bool)>),
    37 => s(Vec<(Address,bool)>),
    38 => t(()),
    39 => u(Vec<(&'a str,&'a str)>),
    40 => v(Vec<(&'a str,&'a str)>),
    41 => w(Vec<(&'a str,&'a str)>),
    42 => x(Vec<u64>),
    43 => y(bool),
    44 => z(&'a str),
    45 => A((Address,bool)),
    46 => B((Address,Option<u32>)),
    47 => C((Address,bool)),
    48 => D((Address,bool)),
    49 => E(bool),
    50 => F(VoteF),
    51 => G(u64),
    52 => H(VoteH<'a>),
    53 => I(VoteI),
    54 => J(AssetRequest2<'a>),
    55 => K(VoteK<'a>),
    56 => L(VoteL),
    57 => M((Address,bool)),
    58 => N(VoteN),
    59 => O(VoteO<'a>),
    60 => P(()),
    61 => Q(Option<u64>),
    62 => R(VoteR<'a>),
    63 => S(VoteS),
    64 => T(u64),
    65 => W(u64),
    66 => X(u64),
    67 => Y(bool),
    68 => Z((Address,bool)),
    69 => aa((Ipv4Addr,bool)),
    70 => bb(u64),
    71 => cc(u64),
    72 => dd((&'a str,Option<u64>)),
    73 => ee(bool),
    74 => ff(Option<&'a str>),
    75 => gg(VoteGg),
    76 => hh(VoteHh),
    77 => ii(bool),
    78 => jj(u8),
    79 => kk(u64),
    80 => mm(u64),
    81 => nn(VoteNn),
    82 => oo(bool),
    83 => pp(bool),
    84 => qq(VoteQq<'a>),
    85 => rr(VoteRr<'a>),
    86 => ss(VoteRr<'a>),
    87 => tt(VoteTt<'a>),
    88 => uu(VoteUu<'a>),
    89 => vv(bool),
    90 => ww(Vec<(u64,bool)>),
    91 => xx(Vec<(u64,bool)>),
    92 => yy(VoteYy),
    93 => zz(bool),
    94 => AA(bool),
    95 => BB(UpperBb),
    96 => CC(bool),
    98 => EE(bool),
    99 => FF(()),
    100 => HH(UpperHh<'a>),
    101 => II(UpperIi<'a>),
    102 => JJ(UpperJj),
    103 => KK(bool),
    104 => LL(OutcomeOperation<'a>),
    105 => OO(&'a str),
    106 => PP(UpperPp),
    107 => QQ(UpperQq<'a>),
    108 => RR(u64),
    109 => TT(UpperTt<'a>),
    110 => UU(UpperUu),
    111 => VV(bool),
    112 => WW(Vec<(Address,bool)>),
    113 => XX(UpperXx<'a>),
    114 => YY(Option<ValidatorL1Vote<'a>>),
    115 => ZZ(&'a str),
    116 => aaa(VoteAaa<'a>),
    117 => bbb(VoteBbb<'a>),
    118 => ccc(VoteBbb<'a>),
    119 => fff(VoteFff),
    120 => ggg(Vec<(&'a str,Option<&'a str>)>),
    121 => hhh(Option<&'a str>),
    122 => iii(Vec<(&'a str,Option<&'a str>)>),
    123 => jjj(bool),
    124 => kkk(VoteKkk),
    125 => lll(VoteLll),
    126 => mmm(VoteKkk),
    127 => nnn(Option<u64>),
    128 => ooo(u64),
    129 => ppp(Vec<(&'a str,Option<&'a str>)>),
    130 => qqq(Option<VoteQqq>),
    131 => rrr(bool),
    132 => sss(bool),
    133 => ttt(()),
}

impl<'a> GlobalVote<'a> {
    pub fn encode(&self, mode: ContainerMode) -> Result<Vec<u8>, LengthOverflow> {
        let mut w = Writer::action(ContainerMode::Map, &ACTION_VARIANTS[20])?;
        let (key, child) = self.selector().names();
        w.bytes[0] += 1;
        key.write(&mut w)?;
        if let Some(name) = child {
            w.bytes.push(0x81);
            name.write(&mut w)?;
        }
        w.mode = mode;
        self.write_payload(&mut w)?;
        Ok(w.bytes)
    }

    /// Both formats start with the same map. A struct can occur within
    /// a tuple or list, so try each complete schema with a single mode.
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        [ContainerMode::Map, ContainerMode::Array]
            .into_iter()
            .find_map(|mode| {
                let mut r = Reader::body(bytes, None);
                if r.mode != ContainerMode::Map || r.header()?.0.index != 20 {
                    return None;
                }
                let selector = VoteGlobalSelector::parse(&mut r)?;
                r.mode = mode;
                let value = Self::read_payload(&mut r, selector)?;
                (r.done() && value.encode(mode).ok()? == bytes).then_some(value)
            })
    }

    pub fn signing_digest(
        &self,
        context: &crate::ActionContext,
        payload: Option<crate::user::MultiSigPayload>,
    ) -> Result<[u8; 32], LengthOverflow> {
        let map = self.encode(ContainerMode::Map)?;
        let multi = payload.map(|p| p.encode_l1(&map));
        Ok(crate::rmp_signable::signing_digest(
            context.chain,
            multi.as_deref().unwrap_or(&map),
            context.nonce,
            context.vault_address,
            context.expires_after,
        ))
    }
}
