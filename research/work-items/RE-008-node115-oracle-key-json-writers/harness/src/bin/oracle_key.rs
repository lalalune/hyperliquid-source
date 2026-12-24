//! Roots of one group of writers; see `roots.rs`.
#[path = "../roots.rs"]
mod roots;
use roots::*;
#[path = "../filler.rs"]
mod filler;
keep! {
    K0 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, OraclePxs)>>;
    K1 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<(Time, W<8>)>>;
    K2 = <OraclePxs as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K3 = <InnerTime as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K4 = <P<'static> as SerializeSeq>::serialize_element::<InnerTime>;
    K5 = <P<'static> as SerializeMap>::serialize_entry::<str, InnerTime>;
    K6 = <P<'static> as SerializeMap>::serialize_entry::<str, VecDeque<W<24>>>;
    K7 = <P<'static> as SerializeMap>::serialize_entry::<str, QIter<W<4>>>;
    K8 = <P<'static> as SerializeMap>::serialize_entry::<str, W<8>>;
    K9 = <P<'static> as SerializeMap>::serialize_entry::<str, OraclePxs>;
    K10 = <SpecialRefOracleKey as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K11 = <OracleKind as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K12 = <ReferenceOracleKeyN as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K13 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeMap<u64, u64>>;
    K14 = <P<'static> as SerializeMap>::serialize_entry::<str, u64>;
    K15 = <P<'static> as SerializeSeq>::serialize_element::<u64>;
    K16 = <P<'static> as SerializeMap>::serialize_entry::<str, BTreeSet<M64>>;
    K17 = <Wide<1> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K18 = <Wide<2> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K19 = <Wide<3> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K20 = <Wide<4> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K21 = <Wide<5> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K22 = <Wide<6> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K23 = <Wide<7> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K24 = <Wide<8> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K25 = <Wide<9> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K26 = <Wide<10> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K27 = <Wide<11> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K28 = <Wide<12> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K29 = <Wide<13> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K30 = <Wide<14> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K31 = <Wide<15> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K32 = <Wide<16> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K33 = <Wide<17> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K34 = <Wide<18> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K35 = <Wide<19> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K36 = <Wide<20> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K37 = <Wide<21> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K38 = <Wide<22> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K39 = <Wide<23> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K40 = <Wide<24> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K41 = <Wide<25> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K42 = <Wide<26> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K43 = <Wide<27> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K44 = <Wide<28> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K45 = <Wide<29> as Serialize>::serialize::<&'static mut Pretty<'static>>;
    K46 = <Wide<30> as Serialize>::serialize::<&'static mut Pretty<'static>>;
}
fn main() {
    std::hint::black_box([&K0, &K1, &K2, &K3, &K4, &K5, &K6, &K7, &K8, &K9, &K10, &K11, &K12, &K13, &K14, &K15, &K16, &K17, &K18, &K19, &K20, &K21, &K22, &K23, &K24, &K25, &K26, &K27, &K28, &K29, &K30, &K31, &K32, &K33, &K34, &K35, &K36, &K37, &K38, &K39, &K40, &K41, &K42, &K43, &K44, &K45, &K46]);
    filler::all(std::env::args().count());
}
