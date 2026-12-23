//! Roots of one group of writers; see `roots.rs`.
#[path = "../roots.rs"]
mod roots;
use roots::*;
#[path = "../filler.rs"]
mod filler;
entry! {
    E0 E0C VecDeque<u64>;
    E1 E1C BTreeMap<SmallTag, u64>;
    E2 E2C Option<(u64, bool)>;
    E3 E3C VecDeque<W<24>>;
    E4 E4C VecDeque<W<4>>;
    E5 E5C VecDeque<(Time, OraclePxs)>;
    E6 E6C VecDeque<(Time, EthEventId)>;
    E7 E7C L1Map<Address, StakingLink>;
    E8 E8C Half;
    E9 E9C BTreeSet<N64>;
    E10 E10C BTreeSet<Ipv4Addr>;
    E11 E11C Relationships;
    E12 E12C Vec<MarginTier>;
    E13 E13C L1Map<ReferenceOracleKey, W<2>>;
    E14 E14C BTreeSet<SmallTag>;
    E15 E15C StakingLinks;
    E16 E16C L1Map<Address, (u64, Side)>;
    E17 E17C L1Map<u64, i64>;
    E18 E18C L1Map<u64, Vec<f64>>;
    E19 E19C L1Map<String, Option<String>>;
    E20 E20C L1Map<String, TemplateType>;
    E21 E21C L1Map<Address, BTreeSet<N64>>;
}
element! {
    S0 S0C ReferenceOracleKey;
    S1 S1C String;
    S2 S2C TemplateType;
    S3 S3C u64;
    S4 S4C str;
    S5 S5C SmallTag;
}
whole! {
    W0 W0C L1Map<Address, (u64, Side)>;
    W1 W1C L1Map<Address, StakingLink>;
    W2 W2C L1Map<u64, i64>;
    W3 W3C L1Map<u64, Vec<f64>>;
    W4 W4C ReferenceOracleKey;
    W5 W5C (u64, u64);
    W6 W6C (String, String);
    W7 W7C (&'static str, &'static str);
    W8 W8C L1Map<String, Option<String>>;
    W9 W9C L1Map<Address, BTreeSet<N64>>;
    W10 W10C L1Map<String, TemplateType>;
    W11 W11C [MarginTier];
    W12 W12C Ipv4Addr;
    W13 W13C L1Map<ReferenceOracleKey, W<2>>;
    W14 W14C L1Map<Time, W<2>>;
    W15 W15C OraclePxs;
    W16 W16C Vec<f64>;
    W17 W17C Side;
    W18 W18C (str2::Pair,);
    W19 W19C Hash;
    W20 W20C N64;
}
keep! {
    K0 = whole_value;
    K1 = whole_value_c;
    K2 = <P<'static> as SerializeStruct>::serialize_field::<Relationships>;
    K3 = <C<'static> as SerializeStruct>::serialize_field::<Relationships>;
    K4 = <P<'static> as SerializeStruct>::serialize_field::<Option<u64>>;
    K5 = <P<'static> as SerializeStruct>::serialize_field::<String>;
}
fn main() {
    std::hint::black_box([&E0, &E0C, &E1, &E1C, &E2, &E2C, &E3, &E3C, &E4, &E4C, &E5, &E5C, &E6, &E6C, &E7, &E7C, &E8, &E8C, &E9, &E9C,
    &E10, &E10C, &E11, &E11C, &E12, &E12C, &E13, &E13C, &E14, &E14C, &E15, &E15C, &E16, &E16C, &E17, &E17C, &E18, &E18C, &E19, &E19C, &E20,
    &E20C, &E21, &E21C, &S0, &S0C, &S1, &S1C, &S2, &S2C, &S3, &S3C, &S4, &S4C, &S5, &S5C, &W0, &W0C, &W1, &W1C, &W2, &W2C, &W3, &W3C, &W4,
    &W4C, &W5, &W5C, &W6, &W6C, &W7, &W7C, &W8, &W8C, &W9, &W9C, &W10, &W10C, &W11, &W11C, &W12, &W12C, &W13, &W13C, &W14, &W14C, &W15,
    &W15C, &W16, &W16C, &W17, &W17C, &W18, &W18C, &W19, &W19C, &W20, &W20C, &K0, &K1, &K2, &K3, &K4, &K5]);
    filler::all(std::env::args().count());
}
