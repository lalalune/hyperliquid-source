//! serde_json `PrettyFormatter` writers of the node's state records (MIT).
//! `W<N>` and `D<N>` stand for a payload whose writer is a separate function: only size and alignment are meant.
use serde::ser::{Serialize, SerializeMap, SerializeSeq, SerializeStruct, Serializer};
use serde_json::ser::{Compound, CompactFormatter, PrettyFormatter};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;
use std::hint::black_box;

mod filler;
mod hex;
mod types;
pub use hex::*;
pub use types::*;

pub type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
pub type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>, CompactFormatter>;
type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type C<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

/// Keep one address per generic instance: the writer stays a separate function whatever its callers do.
pub struct Keep(#[allow(dead_code)] pub *const ());
unsafe impl Sync for Keep {}
macro_rules! keep { ($($n:ident = $e:expr;)*) => { $( #[used] pub static $n: Keep = Keep($e as *const ()); )* } }
macro_rules! entry { ($($n:ident $c:ident $t:ty;)*) => { $( keep! {
    $n = <P<'static> as SerializeMap>::serialize_entry::<str, $t>;
    $c = <C<'static> as SerializeMap>::serialize_entry::<str, $t>;
} )* } }
macro_rules! element { ($($n:ident $c:ident $t:ty;)*) => { $( keep! {
    $n = <P<'static> as SerializeSeq>::serialize_element::<$t>;
    $c = <C<'static> as SerializeSeq>::serialize_element::<$t>;
} )* } }
macro_rules! whole { ($($n:ident $c:ident $t:ty;)*) => { $( keep! {
    $n = <$t as Serialize>::serialize::<&'static mut Pretty<'static>>;
    $c = <$t as Serialize>::serialize::<&'static mut Compact<'static>>;
} )* } }
entry! {
    E0 F0 VecDeque<u64>; E1 F1 BTreeMap<SmallTag, u64>; E2 F2 Option<(u64, bool)>; E3 F3 VecDeque<W<24>>; E4 F4 VecDeque<W<4>>; E5 F5
    VecDeque<(Time, OraclePxs)>; E6 F6 VecDeque<(Time, EthEventId)>; E7 F7 L1Map<Address, StakingLink>; E8 F8 Half; E9 F9 BTreeSet<u64>;
    E10 F10 BTreeSet<Ipv4Addr>; E11 F11 Relationships; E12 F12 Vec<MarginTier>; E13 F13 L1Map<ReferenceOracleKey, W<2>>; E14 F14
    BTreeSet<SmallTag>; E15 F15 StakingLinks;
}
element! {
    S0 T0 ReferenceOracleKey; S1 T1 String; S2 T2 TemplateType; S3 T3 u64; S4 T4 str; S5 T5 SmallTag;
}
whole! {
    W0 X0 L1Map<Address, (u64, Side)>; W1 X1 L1Map<Address, StakingLink>; W2 X2 L1Map<u64, i64>; W4 X4 L1Map<u64, Vec<f64>>; W6 X6
    ReferenceOracleKey; W8 X8 (u64, u64); W9 X9 (String, String); W10 X10 (&'static str, &'static str); W11 X11 L1Map<String,
    Option<String>>; W12 X12 L1Map<Address, BTreeSet<u64>>; W13 X13 L1Map<String, TemplateType>; W14 X14 [MarginTier]; W15 X15 Ipv4Addr;
    W16 X16 L1Map<ReferenceOracleKey, W<2>>; W17 X17 L1Map<Time, W<2>>; W18 X18 OraclePxs; W19 X19 Vec<f64>; W20 X20 Side; W21 X21 (str2::Pair,);
}
/// Writers whose only address is their call: the optimizer may change their signature.
#[inline(never)]
fn whole_value(v: &serde_json::Value, s: &mut Pretty<'_>) { black_box(v.serialize(s)).ok(); }
#[inline(never)]
fn whole_value_c(v: &serde_json::Value, s: &mut Compact<'_>) { black_box(v.serialize(s)).ok(); }
keep! {
    K10 = whole_value; K11 = whole_value_c;
    K0 = <P<'static> as SerializeStruct>::serialize_field::<Relationships>;
    K1 = <C<'static> as SerializeStruct>::serialize_field::<Relationships>;
    K2 = <P<'static> as SerializeStruct>::serialize_field::<Option<u64>>;
    K3 = <P<'static> as SerializeStruct>::serialize_field::<String>;
}
fn main() { std::hint::black_box([&E0, &F0, &E1, &F1, &E2, &F2, &E3, &F3, &E4, &F4, &E5, &F5, &E6, &F6, &E7, &F7, &E8, &F8, &E9, &F9, &E10,
    &F10, &E11, &F11, &E12, &F12, &E13, &F13, &E14, &F14, &E15, &F15, &S0, &T0, &S1, &T1, &S2, &T2, &S3, &T3, &S4, &T4, &S5, &T5, &W0, &X0,
    &W1, &X1, &W2, &X2, &W4, &X4, &W6, &X6, &W8, &X8, &W9, &X9, &W10, &X10, &W11, &X11, &W12, &X12, &W13, &X13, &W14, &X14, &W15, &X15,
    &W16, &X16, &W17, &X17, &W18, &X18, &W19, &X19, &W20, &X20, &W21, &X21, &K10, &K11, &K0, &K1, &K2, &K3]); filler::all(std::env::args().count()); }
